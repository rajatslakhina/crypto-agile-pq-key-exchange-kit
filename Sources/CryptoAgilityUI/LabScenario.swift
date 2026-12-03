import CryptoAgility
import CryptoKit
import Foundation

/// Compiled-in settings an app hands to the lab. The demo app owns these values.
public struct LabConfiguration: Sendable, Equatable {
    /// The weakest class this build will ever use, whatever a manifest says.
    public var compiledFloor: SecurityClass
    /// How many stored records to create under the classical suite before the kill.
    /// Clamped to `0...maximumRecordCount` by the initializer and at every use site.
    public var recordCount: Int
    /// Work units per simulated background window. Negative values act as zero.
    public var windowBudget: Int

    /// The largest `recordCount` the lab will seed; each record costs one HPKE seal
    /// at launch and stays in memory.
    public static let maximumRecordCount = 10_000

    public init(compiledFloor: SecurityClass = .classical, recordCount: Int = 120, windowBudget: Int = 40) {
        self.compiledFloor = compiledFloor
        self.recordCount = min(max(0, recordCount), Self.maximumRecordCount)
        self.windowBudget = max(0, windowBudget)
    }
}

public struct LabRow: Identifiable, Sendable, Equatable {
    public enum Verdict: Sendable, Equatable {
        /// The message was sealed and opened.
        case delivered
        /// The library rejected an attack or a disallowed message.
        case blocked
        /// The sender refused to send at all (nothing acceptable to negotiate).
        case refused
    }

    public let id: String
    /// Groups rows on screen.
    public let section: String
    public let title: String
    public let detail: String
    public let verdict: Verdict
    /// The suite a delivered message used; nil when nothing was delivered.
    public let suite: SuiteID?

    public init(id: String, section: String, title: String, detail: String, verdict: Verdict, suite: SuiteID? = nil) {
        self.id = id
        self.section = section
        self.title = title
        self.detail = detail
        self.verdict = verdict
        self.suite = suite
    }
}

public struct MigrationSnapshot: Sendable, Equatable {
    public var total = 0
    public var onClassical = 0
    public var onHybrid = 0
    public var pending = 0
    /// Records whose content ciphertext differs from what was written at creation.
    public var contentChanged = 0
    /// Records that decrypt to their original plaintext.
    public var readable = 0
    public var retirable: [SuiteID] = []
    /// The signed kills the migrator was given (`PolicyEngine.migrationInputs().killed`).
    public var killed: [SuiteID] = []
    public var windowsRun = 0
}

/// A scripted, fully real run of the library: one signing server, one recipient
/// server, a current app and a legacy app, three manifests and a set of attacks.
/// Every row is computed by calling the library; nothing is hard-coded.
public actor LabScenario {
    static let transport = "Transport"
    static let manifestSection = "Policy manifest"

    public static let hybrid = XWingHybridSuite.id
    public static let classical = X25519ClassicalSuite.id

    private let configuration: LabConfiguration
    /// The scenario's clock: manifests are stamped from it and every engine checks
    /// them against it, so a custom `now` behaves consistently.
    private let now: Date
    private let signer: ManifestSigner
    private let manifests: [SignedManifest]   // #1, #2, #3
    private let revival: SignedManifest       // #4: validly signed, tries to loosen
    private let serverKeys: Keyring
    private let deviceKeys: Keyring
    private let legacyRegistry = SuiteRegistry([X25519ClassicalSuite()])

    private let clientEngine: PolicyEngine
    private let store = InMemoryRecordStore()
    private let migrator: RewrapMigrator
    private let protector: RecordProtector

    private var serverPolicies: [EffectivePolicy] = []
    private var currentPolicies: [EffectivePolicy] = []
    private var legacyPolicies: [EffectivePolicy] = []
    // Each one-time step is memoised as a Task, so concurrent callers await the
    // same work instead of passing a check, suspending, and repeating it.
    private var preparation: Task<Void, Error>?
    private var seeding: Task<Void, Error>?
    private var attacks: Task<[LabRow], Error>?
    /// How many times records have been seeded (tests assert this stays at 1).
    private(set) var seedingPasses = 0
    /// Test hook: the next N preparation attempts fail before doing any work.
    private var injectedPreparationFailures = 0
    func injectPreparationFailures(_ count: Int) { injectedPreparationFailures = max(0, count) }
    private var injectedAttackFailures = 0
    func injectAttackFailures(_ count: Int) { injectedAttackFailures = max(0, count) }
    private var injectedSeedingFailures = 0
    func injectSeedingFailures(_ count: Int) { injectedSeedingFailures = max(0, count) }
    /// How many preparation attempts have run to completion (tests assert 1).
    private(set) var completedPreparations = 0
    /// Test hook: how many attack runs completed.
    private(set) var completedAttackRuns = 0
    private var originalContent: [String: Data] = [:]
    private var originalPlaintext: [String: Data] = [:]
    private var windowsRun = 0

    public init(configuration: LabConfiguration, now: Date = Date()) throws {
        self.configuration = configuration
        self.now = now
        let signer = try ManifestSigner()
        self.signer = signer
        let issued = now.addingTimeInterval(-60)
        let expires = now.addingTimeInterval(30 * 24 * 3600)
        let m1 = SuiteManifest(
            sequence: 1, issuedAt: issued, expiresAt: expires, minimumClass: .classical,
            entries: [.init(suite: Self.classical, status: .active)]
        )
        let m2 = SuiteManifest(
            sequence: 2, issuedAt: issued, expiresAt: expires, minimumClass: .classical,
            entries: [
                .init(suite: Self.hybrid, status: .active),
                .init(suite: Self.classical, status: .deprecated(sunset: now.addingTimeInterval(14 * 24 * 3600))),
            ]
        )
        let m3 = SuiteManifest(
            sequence: 3, issuedAt: issued, expiresAt: expires, minimumClass: .hybridPostQuantum,
            entries: [
                .init(suite: Self.hybrid, status: .active),
                .init(suite: Self.classical, status: .killed),
            ]
        )
        let m4 = SuiteManifest(
            sequence: 4, issuedAt: issued, expiresAt: expires, minimumClass: .classical,
            entries: [
                .init(suite: Self.classical, status: .active),
                .init(suite: Self.hybrid, status: .active),
            ]
        )
        manifests = [try signer.sign(m1), try signer.sign(m2), try signer.sign(m3)]
        revival = try signer.sign(m4)
        serverKeys = try Keyring(ownerID: "server", suites: [Self.hybrid, Self.classical])
        deviceKeys = try Keyring(ownerID: "device", suites: [Self.hybrid, Self.classical])
        clientEngine = try PolicyEngine(
            trustAnchors: [try signer.trustAnchor()],
            baseline: manifests[0],
            compiledFloor: configuration.compiledFloor,
            store: InMemoryPolicyStateStore(),
            clock: { now }
        )
        protector = RecordProtector(keyring: deviceKeys)
        migrator = RewrapMigrator(store: store, protector: protector)
    }

    // MARK: - Policies

    /// Walks a fresh engine through manifests #1–#3, snapshotting the policy each time.
    private func walk(registry: SuiteRegistry, floor: SecurityClass) async throws -> [EffectivePolicy] {
        let now = self.now
        let engine = try PolicyEngine(
            trustAnchors: [try signer.trustAnchor()],
            baseline: manifests[0],
            compiledFloor: floor,
            registry: registry,
            store: InMemoryPolicyStateStore(),
            clock: { now }
        )
        var policies = [await engine.effectivePolicy()]
        for manifest in manifests.dropFirst() {
            _ = try await engine.accept(manifest)
            policies.append(await engine.effectivePolicy())
        }
        return policies
    }

    private func preparePolicies() async throws {
        let task: Task<Void, Error>
        if let existing = preparation {
            task = existing
        } else {
            task = Task { try await self.preparationAttempt() }
            preparation = task
        }
        try await task.value
    }

    /// Runs one preparation attempt. On failure the attempt clears its own memo
    /// before it completes, so no caller ever writes the memo: a retry can only be
    /// created after the failed attempt has removed itself, and two attempts can
    /// never be memoised (or run) at once.
    private func preparationAttempt() async throws {
        do {
            try await performPreparation()
        } catch {
            preparation = nil
            throw error
        }
    }

    private func performPreparation() async throws {
        if injectedPreparationFailures > 0 {
            injectedPreparationFailures -= 1
            throw CryptoAgilityError.noAcceptableSuite
        }
        serverPolicies = try await walk(registry: .standard, floor: .classical)
        currentPolicies = try await walk(registry: .standard, floor: configuration.compiledFloor)
        legacyPolicies = try await walk(registry: legacyRegistry, floor: .classical)
        _ = try await clientEngine.accept(manifests[1])
        _ = try await clientEngine.accept(manifests[2])
        completedPreparations += 1
    }

    // MARK: - Negotiation

    public func negotiationRows() async throws -> [LabRow] {
        try await preparePolicies()
        let stages = ["Manifest #1 · classical only", "Manifest #2 · X-Wing preferred, classical deprecated", "Manifest #3 · classical killed, floor raised to hybrid"]
        var rows: [LabRow] = []
        for (index, stage) in stages.enumerated() {
            guard index < serverPolicies.count, index < currentPolicies.count, index < legacyPolicies.count else { break }
            let server = serverPolicies[index]
            rows.append(exchange(
                id: "current-\(index)", section: stage, title: "Current app",
                sender: currentPolicies[index], senderRegistry: .standard, server: server
            ))
            rows.append(exchange(
                id: "legacy-\(index)", section: stage, title: "Legacy app (classical only)",
                sender: legacyPolicies[index], senderRegistry: legacyRegistry, server: server
            ))
        }
        // A legacy client that never fetched #3 keeps sending classical after the kill.
        if legacyPolicies.count > 1, let killed = serverPolicies.last {
            rows.append(exchange(
                id: "legacy-stale", section: "Legacy app that missed manifest #3", title: "App on #2, server on #3",
                sender: legacyPolicies[1], senderRegistry: legacyRegistry, server: killed
            ))
        }
        return rows
    }

    private func exchange(id: String, section: String, title: String, sender: EffectivePolicy, senderRegistry: SuiteRegistry, server: EffectivePolicy) -> LabRow {
        let sealer = EnvelopeSealer(registry: senderRegistry)
        let envelope: Envelope
        do {
            envelope = try sealer.seal(Data("hello".utf8), to: serverKeys.bundle, policy: sender)
        } catch {
            return LabRow(id: id, section: section, title: title, detail: "Refuses to send: \(Self.describe(error))", verdict: .refused)
        }
        do {
            let opened = try EnvelopeOpener().open(envelope, with: serverKeys, policy: server)
            var detail = "Sealed with \(Self.shortName(opened.suite)); server opened it"
            if opened.advisory != nil { detail += " (sender on an older manifest)" }
            return LabRow(id: id, section: section, title: title, detail: detail, verdict: .delivered, suite: opened.suite)
        } catch {
            return LabRow(id: id, section: section, title: title, detail: "Server rejected: \(Self.describe(error))", verdict: .blocked)
        }
    }

    // MARK: - Attacks

    /// The attack run is computed once so every caller sees identical rows. A failed
    /// run clears its own memo (see `attacksAttempt`), so a failure is retried rather
    /// than cached, like preparation and seeding.
    public func attackRows() async throws -> [LabRow] {
        try await preparePolicies()
        let task: Task<[LabRow], Error>
        if let existing = attacks {
            task = existing
        } else {
            task = Task { try await self.attacksAttempt() }
            attacks = task
        }
        return try await task.value
    }

    private func attacksAttempt() async throws -> [LabRow] {
        do {
            let rows = try await performAttacks()
            completedAttackRuns += 1
            return rows
        } catch {
            attacks = nil
            throw error
        }
    }

    /// The manifest attacks run against a second device that has also applied #1–#3,
    /// so the device whose records the Re-wrap tab migrates is never touched by them.
    private func attackedDevice() async throws -> PolicyEngine {
        let now = self.now
        let engine = try PolicyEngine(
            trustAnchors: [try signer.trustAnchor()],
            baseline: manifests[0],
            compiledFloor: configuration.compiledFloor,
            store: InMemoryPolicyStateStore(),
            clock: { now }
        )
        for manifest in manifests.dropFirst() {
            _ = try await engine.accept(manifest)
        }
        return engine
    }

    private func performAttacks() async throws -> [LabRow] {
        try await preparePolicies()
        if injectedAttackFailures > 0 {
            injectedAttackFailures -= 1
            throw CryptoAgilityError.noAcceptableSuite
        }
        guard serverPolicies.count > 1, currentPolicies.count > 1 else { return [] }
        let device = try await attackedDevice()
        let senderOn2 = currentPolicies[1]
        let serverOn2 = serverPolicies[1]
        var rows: [LabRow] = []

        // 1. Strip the hybrid key from the bundle the sender fetches.
        let stripped = KeyBundle(
            ownerID: serverKeys.bundle.ownerID,
            keys: serverKeys.bundle.keys.filter { $0.suite != Self.hybrid }
        )
        let strippedEnvelope = try? EnvelopeSealer().seal(Data("secret".utf8), to: stripped, policy: senderOn2)
        rows.append(openAttempt(
            id: "strip", section: Self.transport, title: "MITM strips X-Wing from the server's key bundle",
            envelope: strippedEnvelope, policy: serverOn2
        ))

        // 2. Same, but the attacker also rewrites the digest field to the real one.
        let forged = strippedEnvelope.map {
            Envelope(
                suite: $0.suite, senderManifestSequence: $0.senderManifestSequence,
                senderSupported: $0.senderSupported, recipientBundleDigest: serverKeys.bundleDigest,
                payload: $0.payload
            )
        }
        rows.append(openAttempt(
            id: "strip-forge", section: Self.transport, title: "…and forges the bundle-digest field",
            envelope: forged, policy: serverOn2
        ))

        // 3. A sender that picks classical although both sides support X-Wing.
        let downgraded = try? EnvelopeSealer().seal(
            Data("secret".utf8), to: serverKeys.bundle, suite: Self.classical, policy: senderOn2
        )
        rows.append(openAttempt(
            id: "downgrade", section: Self.transport, title: "Sender picks classical when X-Wing is available",
            envelope: downgraded, policy: serverOn2
        ))

        // 4. Replay manifest #2 after #3.
        rows.append(await manifestAttempt(on: device, id: "rollback", section: Self.manifestSection, title: "Replay manifest #2 after #3", manifest: manifests[1]))

        // 5. A validly signed #4 that tries to revive classical and lower the floor.
        do {
            let outcome = try await device.accept(revival)
            let policy = await device.effectivePolicy()
            if case .applied(_, let ignored) = outcome, !ignored.isEmpty, !policy.permits(Self.classical) {
                rows.append(LabRow(
                    id: "revive", section: Self.manifestSection, title: "Signed #4 revives classical, lowers floor",
                    detail: "Applied, but \(ignored.count) loosening(s) ignored; classical stays killed, floor stays \(policy.floor.rawValue)",
                    verdict: .blocked
                ))
            } else {
                rows.append(LabRow(id: "revive", section: Self.manifestSection, title: "Signed #4 revives classical, lowers floor", detail: "Loosening took effect", verdict: .delivered))
            }
        } catch {
            rows.append(LabRow(id: "revive", section: Self.manifestSection, title: "Signed #4 revives classical, lowers floor", detail: Self.describe(error), verdict: .blocked))
        }

        // 6–8. Signature and payload forgeries against a would-be manifest #5.
        let attacker = try ManifestSigner()
        let next = SuiteManifest(
            sequence: 5, issuedAt: now.addingTimeInterval(-60), expiresAt: now.addingTimeInterval(3600),
            minimumClass: .classical, entries: [.init(suite: Self.classical, status: .active)]
        )
        let genuine = try signer.sign(next)
        let forgedBySomeoneElse = try attacker.sign(next)
        rows.append(await manifestAttempt(
            on: device,
            id: "forge-pq", section: Self.manifestSection, title: "Valid Ed25519, forged ML-DSA-65",
            manifest: SignedManifest(payload: genuine.payload, classicalSignature: genuine.classicalSignature, postQuantumSignature: forgedBySomeoneElse.postQuantumSignature)
        ))
        rows.append(await manifestAttempt(
            on: device,
            id: "forge-classical", section: Self.manifestSection, title: "Valid ML-DSA-65, forged Ed25519",
            manifest: SignedManifest(payload: genuine.payload, classicalSignature: forgedBySomeoneElse.classicalSignature, postQuantumSignature: genuine.postQuantumSignature)
        ))
        var tampered = genuine.payload
        tampered.append(contentsOf: Data(" ".utf8))
        rows.append(await manifestAttempt(
            on: device,
            id: "tamper", section: Self.manifestSection, title: "Manifest payload edited after signing",
            manifest: SignedManifest(payload: tampered, classicalSignature: genuine.classicalSignature, postQuantumSignature: genuine.postQuantumSignature)
        ))
        return rows
    }

    private func openAttempt(id: String, section: String, title: String, envelope: Envelope?, policy: EffectivePolicy) -> LabRow {
        guard let envelope else {
            return LabRow(id: id, section: section, title: title, detail: "Sender refused to seal", verdict: .refused)
        }
        do {
            _ = try EnvelopeOpener().open(envelope, with: serverKeys, policy: policy)
            return LabRow(id: id, section: section, title: title, detail: "Accepted with \(Self.name(envelope.suite))", verdict: .delivered, suite: envelope.suite)
        } catch {
            return LabRow(id: id, section: section, title: title, detail: Self.describe(error), verdict: .blocked)
        }
    }

    private func manifestAttempt(on engine: PolicyEngine, id: String, section: String, title: String, manifest: SignedManifest) async -> LabRow {
        do {
            _ = try await engine.accept(manifest)
            return LabRow(id: id, section: section, title: title, detail: "Accepted", verdict: .delivered)
        } catch {
            return LabRow(id: id, section: section, title: title, detail: Self.describe(error), verdict: .blocked)
        }
    }

    // MARK: - Data at rest

    /// Creates the configured number of records under manifest #1 (classical only).
    public func seedRecords() async throws {
        let task: Task<Void, Error>
        if let existing = seeding {
            task = existing
        } else {
            task = Task { try await self.seedingAttempt() }
            seeding = task
        }
        try await task.value
    }

    /// One seeding attempt; like `preparationAttempt`, it clears its own memo on
    /// failure. Retrying is safe because `insert` replaces records by id.
    private func seedingAttempt() async throws {
        do {
            try await performSeeding()
        } catch {
            seeding = nil
            throw error
        }
    }

    private func performSeeding() async throws {
        try await preparePolicies()
        // Records are written under manifest #1 as the *server* evaluates it (classical
        // only), so seeding works whatever floor this build compiles in.
        guard let classicalEra = serverPolicies.first else { return }
        if injectedSeedingFailures > 0 {
            injectedSeedingFailures -= 1
            throw CryptoAgilityError.noAcceptableSuite
        }
        seedingPasses += 1
        for index in 0..<min(max(0, configuration.recordCount), LabConfiguration.maximumRecordCount) {
            let digits = String(index)
            let id = "note-" + String(repeating: "0", count: max(0, 4 - digits.count)) + digits
            let plaintext = Data("Private note \(index)".utf8)
            let record = try protector.protect(plaintext, id: id, policy: classicalEra)
            await store.insert(record)
            originalContent[id] = record.sealedContent
            originalPlaintext[id] = plaintext
        }
    }

    /// One simulated `BGProcessingTask` window under the current device policy.
    public func runWindow() async throws -> MigrationReport? {
        try await seedRecords()
        let inputs = await clientEngine.migrationInputs()
        switch try await migrator.runWindow(policy: inputs.policy, killed: inputs.killed, budget: configuration.windowBudget) {
        case .ran(let report):
            windowsRun += 1
            return report
        case .alreadyRunning:
            return nil
        }
    }

    public func migrationSnapshot() async throws -> MigrationSnapshot {
        try await seedRecords()
        var snapshot = MigrationSnapshot()
        for record in await store.allRecords() {
            snapshot.total += 1
            if record.wrap.suite == Self.classical { snapshot.onClassical += 1 }
            if record.wrap.suite == Self.hybrid { snapshot.onHybrid += 1 }
            if record.pendingWrap != nil { snapshot.pending += 1 }
            if originalContent[record.id] != record.sealedContent { snapshot.contentChanged += 1 }
            if let plaintext = try? protector.read(record), plaintext == originalPlaintext[record.id] {
                snapshot.readable += 1
            }
        }
        let inputs = await clientEngine.migrationInputs()
        snapshot.retirable = try await migrator.retirableSuites(inputs).sorted()
        snapshot.killed = inputs.killed.sorted()
        snapshot.windowsRun = windowsRun
        return snapshot
    }

    // MARK: - Text

    public static func name(_ suite: SuiteID) -> String {
        switch suite {
        case hybrid: return "X-Wing hybrid (ML-KEM-768 + X25519)"
        case classical: return "classical X25519"
        default: return suite.rawValue
        }
    }

    public static func shortName(_ suite: SuiteID) -> String {
        switch suite {
        case hybrid: return "X-Wing hybrid"
        case classical: return "classical X25519"
        default: return suite.rawValue
        }
    }

    public static func describe(_ error: Error) -> String {
        guard let error = error as? CryptoAgilityError else { return "unexpected error" }
        switch error {
        case .noAcceptableSuite: return "no acceptable suite, update required"
        case .suiteNotPermitted(let suite): return "\(shortName(suite)) is not permitted"
        case .bundleMismatch: return "bundle digest mismatch"
        case .decryptionFailed: return "decryption failed (transcript bound into HPKE)"
        case .downgradeDetected(let chosen, let expected): return "downgrade detected: \(shortName(chosen)) chosen, \(shortName(expected)) expected"
        case .manifestRollback(let current, let offered): return "rollback rejected (#\(offered) < #\(current))"
        case .manifestSignatureInvalid: return "rejected: signature check failed (Ed25519 and ML-DSA-65 must both verify)"
        case .manifestMalformed: return "rejected: malformed manifest"
        case .manifestExpired: return "rejected: expired"
        case .manifestNotYetValid: return "rejected: not yet valid"
        case .manifestConflict(let sequence): return "rejected: conflicting manifest #\(sequence)"
        default: return String(describing: error)
        }
    }
}
