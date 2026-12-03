import Foundation
import Synchronization

/// What this device may use *right now*: the result of evaluating the current
/// manifest against the compiled-in floor, the device's ratchets, the suites this
/// build can execute, and the clock.
///
/// A pure value, so negotiation and envelope code never touch mutable state.
public struct EffectivePolicy: Sendable, Equatable {
    public let manifestSequence: UInt64
    /// `max(compiled floor, stored floor)`. The stored floor is unsigned (see
    /// `PolicyEngine.ratchetsOverrideManifest`).
    public let floor: SecurityClass
    /// True once the manifest has expired. A stale manifest only ever tightens
    /// policy: deprecated suites stop being usable, active ones keep working.
    public let isStale: Bool
    /// Suites usable for new seals and inbound messages, most preferred first.
    /// Every active suite ranks above every deprecated one.
    public let ranking: [SuiteID]

    public init(manifestSequence: UInt64, floor: SecurityClass, isStale: Bool, ranking: [SuiteID]) {
        self.manifestSequence = manifestSequence
        self.floor = floor
        self.isStale = isStale
        self.ranking = ranking
    }

    public func permits(_ suite: SuiteID) -> Bool { ranking.contains(suite) }

    /// The suite new data should be written with, if any.
    public var preferred: SuiteID? { ranking.first }

    /// Default-deny evaluation. A suite is usable only if the manifest lists it, this
    /// build registers it, it isn't killed or tombstoned, its class meets the floor,
    /// and (if deprecated) its sunset hasn't passed and the manifest isn't stale.
    /// If the manifest lists a suite twice, the first entry wins.
    public static func evaluate(
        manifest: SuiteManifest,
        floor: SecurityClass,
        tombstones: Set<SuiteID>,
        registry: SuiteRegistry,
        now: Date
    ) -> EffectivePolicy {
        let stale = now >= manifest.expiresAt
        var seen = Set<SuiteID>()
        var active: [SuiteID] = []
        var deprecated: [SuiteID] = []
        for entry in manifest.entries {
            guard seen.insert(entry.suite).inserted else { continue }
            guard let suite = registry.suite(entry.suite) else { continue }
            guard !tombstones.contains(entry.suite), suite.securityClass >= floor else { continue }
            switch entry.status {
            case .active:
                active.append(entry.suite)
            case .deprecated(let sunset):
                if !stale && now < sunset { deprecated.append(entry.suite) }
            case .killed:
                continue
            }
        }
        return EffectivePolicy(
            manifestSequence: manifest.sequence,
            floor: floor,
            isStale: stale,
            ranking: active + deprecated
        )
    }
}

/// What a device must remember between launches for rollback protection and the
/// two one-way ratchets.
public struct PolicyState: Codable, Sendable, Equatable {
    public var manifest: SignedManifest
    /// Suites recorded as killed: from accepted manifests, plus anything written to
    /// stored state (unsigned).
    public var tombstones: Set<SuiteID>
    /// The highest floor recorded in stored state (unsigned): normally the highest
    /// `minimumClass` any accepted manifest declared.
    public var floor: SecurityClass
    /// The highest manifest sequence this device has ever accepted. Kept separately
    /// from `manifest` so rollback protection survives even if the stored manifest
    /// can no longer be verified (for example after its signing anchor is retired).
    public var highestSequence: UInt64

    public init(manifest: SignedManifest, tombstones: Set<SuiteID>, floor: SecurityClass, highestSequence: UInt64 = 0) {
        self.manifest = manifest
        self.tombstones = tombstones
        self.floor = floor
        self.highestSequence = highestSequence
    }

    private enum CodingKeys: String, CodingKey { case manifest, tombstones, floor, highestSequence }

    /// State persisted by v1.0–v1.2 has no `highestSequence`; it decodes as 0.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        manifest = try container.decode(SignedManifest.self, forKey: .manifest)
        tombstones = try container.decode(Set<SuiteID>.self, forKey: .tombstones)
        floor = try container.decode(SecurityClass.self, forKey: .floor)
        highestSequence = try container.decodeIfPresent(UInt64.self, forKey: .highestSequence) ?? 0
    }
}

/// Persistence for ``PolicyState``. Synchronous on purpose: ``PolicyEngine`` never
/// suspends while it holds a decision, so two concurrent `accept` calls can't
/// interleave and persist an older manifest over a newer one.
///
/// In an app, back this with the Keychain. Rollback protection is only as durable as
/// this store: if it is wiped, the device falls back to the compiled baseline.
public protocol PolicyStateStore: Sendable {
    func load() throws -> PolicyState?
    func save(_ state: PolicyState) throws
}

public final class InMemoryPolicyStateStore: PolicyStateStore {
    private let storage: Mutex<PolicyState?>

    public init(_ initial: PolicyState? = nil) {
        storage = Mutex(initial)
    }

    public func load() throws -> PolicyState? { storage.withLock { $0 } }
    public func save(_ state: PolicyState) throws { storage.withLock { $0 = state } }
}

/// Owns the device's view of the server's cipher-suite policy.
///
/// Guarantees, each covered by tests:
/// - A manifest is applied only if both its Ed25519 and ML-DSA-65 signatures verify
///   against one pinned ``ManifestTrustAnchor``.
/// - Sequence numbers never go backwards (rollback), and a second, different
///   manifest with the current sequence is rejected (equivocation).
/// - **Kills are permanent** and **the floor only rises** while the stored ratchets
///   are intact (deleting them is undetectable; see the README's Limits). A validly signed manifest
///   that tries to revive a killed suite or lower the floor is still applied for
///   everything else, and the loosening is ignored and reported.
/// - No method suspends, so concurrent callers are serialised by the actor without
///   reentrancy windows.
public actor PolicyEngine {
    public enum Loosening: Hashable, Sendable {
        case floorLowered(ratchet: SecurityClass, offered: SecurityClass)
        case killRevoked(SuiteID)
    }

    public enum AcceptOutcome: Equatable, Sendable {
        /// The manifest is now current. `ignored` lists any attempted loosening the
        /// ratchets refused. Report it: it means either the signing pipeline is
        /// misbehaving or compromised, or this device's stored ratchet state was
        /// tampered with (for example a planted tombstone for a suite a later honest
        /// manifest lists; see `ratchetsOverrideManifest`).
        case applied(sequence: UInt64, ignored: Set<Loosening>)
        /// Byte-identical to the current manifest; nothing changed.
        case alreadyCurrent
    }

    private let anchors: [ManifestTrustAnchor]
    private let registry: SuiteRegistry
    private let compiledFloor: SecurityClass
    private let store: any PolicyStateStore
    private let allowedClockSkew: TimeInterval
    private let clock: @Sendable () -> Date

    private var state: PolicyState
    private var current: SuiteManifest

    /// - Parameters:
    ///   - trustAnchors: Pinned signing identities. A manifest must verify fully
    ///     against at least one; list two to rotate signing keys without a release.
    ///   - baseline: The signed manifest compiled into this build. It is trusted even
    ///     if it has expired (the app must work offline), but an expired baseline
    ///     evaluates as stale and therefore strict.
    ///   - compiledFloor: The weakest class this build will ever use, whatever any
    ///     manifest says.
    ///   - store: Where state survives relaunches. The stored ratchets (tombstones,
    ///     floor, highest sequence) are always kept: *adding* to them can't loosen
    ///     policy, but they are unsigned, so tampering can remove suites or freeze
    ///     updates (see `ratchetsOverrideManifest`, `hasUnusablePolicy` and
    ///     `hasUnverifiedHighWater`). The stored *manifest* is used only if it still verifies against
    ///     `trustAnchors`; otherwise the baseline is used. If the store throws on
    ///     load, initialisation throws rather than overwrite state it couldn't read.
    public init(
        trustAnchors: [ManifestTrustAnchor],
        baseline: SignedManifest,
        compiledFloor: SecurityClass,
        registry: SuiteRegistry = .standard,
        store: any PolicyStateStore,
        allowedClockSkew: TimeInterval = 300,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) throws {
        let baselineManifest = try Self.verifiedDecode(baseline, anchors: trustAnchors)
        var chosenState = PolicyState(
            manifest: baseline,
            tombstones: Self.kills(in: baselineManifest),
            floor: baselineManifest.minimumClass,
            highestSequence: baselineManifest.sequence
        )
        var chosenManifest = baselineManifest

        if let stored = try store.load() {
            // Adding to the ratchets can't loosen policy, so they are merged whether
            // or not the stored manifest still verifies. Tampering with them is
            // detected by the flags below, not prevented; deleting them is not
            // detected (see the README's Limits).
            chosenState.tombstones.formUnion(stored.tombstones)
            chosenState.floor = max(chosenState.floor, stored.floor)
            chosenState.highestSequence = max(chosenState.highestSequence, stored.highestSequence)
            if let storedManifest = try? Self.verifiedDecode(stored.manifest, anchors: trustAnchors) {
                chosenState.highestSequence = max(chosenState.highestSequence, storedManifest.sequence)
                if storedManifest.sequence >= baselineManifest.sequence {
                    chosenState.manifest = stored.manifest
                    chosenManifest = storedManifest
                }
            }
        }
        // The verified manifest's own kills and floor always apply, so a tombstone
        // deleted from stored state, or a stored floor lowered below that manifest's,
        // heals on the next launch.
        chosenState.tombstones.formUnion(Self.kills(in: chosenManifest))
        chosenState.floor = max(chosenState.floor, chosenManifest.minimumClass)

        try store.save(chosenState)

        self.anchors = trustAnchors
        self.registry = registry
        self.compiledFloor = compiledFloor
        self.store = store
        self.allowedClockSkew = allowedClockSkew.isFinite ? max(0, allowedClockSkew) : 0
        self.clock = clock
        self.state = chosenState
        self.current = chosenManifest
    }

    public var currentManifest: SuiteManifest { current }
    public var tombstones: Set<SuiteID> { state.tombstones }
    public var highestSequence: UInt64 { state.highestSequence }

    /// True when the rollback high-water mark comes from stored state rather than
    /// from the current, verified manifest — for example after the anchor that
    /// signed the last manifest was retired. In that state every manifest at or
    /// below `highestSequence` is rejected as `manifestRollback(current:
    /// highestSequence, ...)`. If the stored state was tampered with (an inflated
    /// sequence), this is how the app detects the resulting freeze: compare the
    /// error's `current` with `currentManifest.sequence`, or check this flag.
    /// Because it is also true on the legitimate anchor-retirement path, it is a
    /// signal to investigate, never a reason to reset the store automatically.
    public var hasUnverifiedHighWater: Bool { state.highestSequence > current.sequence }

    /// True when nothing is usable (`effectivePolicy().ranking` is empty) only
    /// because of this device's ratchets: on its own, the current manifest would
    /// still permit a suite this build registers, but stored tombstones or the
    /// stored floor block it. No signed manifest can undo that state. It means
    /// either the server is trying to revive suites it killed earlier (the ratchet
    /// refuses; ship a new suite id instead) or the stored state was tampered with.
    /// A server that legitimately kills everything this build can run does *not*
    /// set this flag: that case is `ranking.isEmpty` with the manifest agreeing.
    /// It can also be true legitimately when the current manifest is an older
    /// compiled baseline (for example after anchor retirement), so treat it as a
    /// signal to investigate, not as proof of tampering.
    public var hasUnusablePolicy: Bool {
        let (actual, withoutRatchets) = rankingsWithAndWithoutRatchets()
        return actual.ranking.isEmpty && !withoutRatchets.ranking.isEmpty
    }

    /// True when the device's stored ratchets change which suites are permitted:
    /// the current manifest and compiled floor on their own would give a different
    /// ranking than the one the device actually uses. Both evaluations use the same
    /// manifest, clock and registry, so any difference comes from stored tombstones
    /// or the stored floor. It covers every tombstone or floor change that alters the
    /// current ranking: on the strongest suite (a silent downgrade of new seals), on a
    /// weaker one (silently dropping interop), or on all of them (`hasUnusablePolicy`).
    /// A change aimed at a suite the current manifest doesn't list shows up once a
    /// manifest lists it.
    ///
    /// Legitimate causes: a manifest that tries to revive a suite this device saw
    /// killed or to lower the floor below what it has seen, and a current manifest
    /// that is an older compiled baseline than the stored ratchets (for example after
    /// a build retires the anchor that signed the last manifest). Otherwise the stored
    /// state was tampered with. Never reset the store automatically on this flag:
    /// that would also discard genuine ratchets and could revive killed suites.
    public var ratchetsOverrideManifest: Bool {
        let (actual, withoutRatchets) = rankingsWithAndWithoutRatchets()
        return actual.ranking != withoutRatchets.ranking
    }

    /// The real policy, and the policy the current manifest and compiled floor
    /// would give on their own (only the manifest's own kills, no stored ratchets).
    private func rankingsWithAndWithoutRatchets() -> (EffectivePolicy, EffectivePolicy) {
        let now = clock()
        let actual = EffectivePolicy.evaluate(manifest: current, floor: effectiveFloor, tombstones: state.tombstones, registry: registry, now: now)
        let withoutRatchets = EffectivePolicy.evaluate(
            manifest: current, floor: max(compiledFloor, current.minimumClass), tombstones: Self.kills(in: current), registry: registry, now: now
        )
        return (actual, withoutRatchets)
    }
    public var effectiveFloor: SecurityClass { max(compiledFloor, state.floor) }

    public func effectivePolicy() -> EffectivePolicy {
        EffectivePolicy.evaluate(
            manifest: current,
            floor: effectiveFloor,
            tombstones: state.tombstones,
            registry: registry,
            now: clock()
        )
    }

    /// The inputs for one ``RewrapMigrator`` window or a
    /// ``RewrapMigrator/retirableSuites(_:)`` check, read in one isolated
    /// step so no `accept` can land between the policy and the kills.
    ///
    /// `killed` is exactly the set of suites the verified current manifest lists as
    /// killed. Stored tombstones aren't signed, so one planted in stored state never
    /// moves data down or makes a key look safe to destroy, whatever the tamper flags
    /// say; one deleted from stored state doesn't matter either, because `killed` never
    /// reads them.
    ///
    /// `signedFloor` is the floor key retirement uses: the compiled floor or the
    /// current manifest's `minimumClass`, whichever is stricter. It ignores the stored
    /// floor for the same reason `killed` ignores stored tombstones.
    ///
    /// The cost: for migration and key retirement a kill or floor counts only while the
    /// current manifest still asserts it. If a later manifest drops the entry, tries
    /// to revive the suite or lower the floor (ignored for policy, but that manifest no
    /// longer asserts them), or a build that retired the signing anchor falls back to
    /// an older baseline, the suite stays unusable, but its records are no longer
    /// moved *down* off it (they still move up) and its key is reported as retirable
    /// only if it is below `signedFloor`. ``MigrationReport/notPermitted`` shows the
    /// records left in place. Servers should therefore keep listing killed suites as
    /// killed and keep the floor.
    public func migrationInputs() -> MigrationInputs {
        MigrationInputs(
            policy: effectivePolicy(),
            killed: Self.kills(in: current),
            signedFloor: max(compiledFloor, current.minimumClass)
        )
    }

    /// Verifies, validates and (if newer) applies a manifest from the server.
    public func accept(_ signed: SignedManifest) throws -> AcceptOutcome {
        let offered = try Self.verifiedDecode(signed, anchors: anchors)

        if offered.sequence < current.sequence {
            throw CryptoAgilityError.manifestRollback(current: current.sequence, offered: offered.sequence)
        }
        if offered.sequence == current.sequence {
            guard signed.payload == state.manifest.payload else {
                throw CryptoAgilityError.manifestConflict(sequence: offered.sequence)
            }
            return .alreadyCurrent
        }
        // The device may have seen a higher sequence whose manifest it can no longer
        // verify (see `init`); anything at or below it is still a rollback.
        if offered.sequence <= state.highestSequence {
            throw CryptoAgilityError.manifestRollback(current: state.highestSequence, offered: offered.sequence)
        }

        let now = clock()
        guard offered.expiresAt > offered.issuedAt else { throw CryptoAgilityError.manifestMalformed }
        guard offered.issuedAt <= now.addingTimeInterval(allowedClockSkew) else {
            throw CryptoAgilityError.manifestNotYetValid
        }
        guard offered.expiresAt > now else { throw CryptoAgilityError.manifestExpired }

        var ignored = Set<Loosening>()
        if offered.minimumClass < state.floor {
            ignored.insert(.floorLowered(ratchet: state.floor, offered: offered.minimumClass))
        }
        for entry in offered.entries where state.tombstones.contains(entry.suite) {
            if entry.status != .killed { ignored.insert(.killRevoked(entry.suite)) }
        }

        let next = PolicyState(
            manifest: signed,
            tombstones: state.tombstones.union(Self.kills(in: offered)),
            floor: max(state.floor, offered.minimumClass),
            highestSequence: offered.sequence
        )
        // Persist first: if saving fails, memory and disk still agree on the old state.
        try store.save(next)
        state = next
        current = offered
        return .applied(sequence: offered.sequence, ignored: ignored)
    }

    private static func verifiedDecode(_ signed: SignedManifest, anchors: [ManifestTrustAnchor]) throws -> SuiteManifest {
        guard anchors.contains(where: { $0.verifies(signed) }) else {
            throw CryptoAgilityError.manifestSignatureInvalid
        }
        return try ManifestCodec.decode(signed.payload)
    }

    private static func kills(in manifest: SuiteManifest) -> Set<SuiteID> {
        Set(manifest.entries.filter { $0.status == .killed }.map(\.suite))
    }
}

/// What ``PolicyEngine/migrationInputs()`` returns: a policy and the signed kills it
/// was evaluated with, taken from one snapshot of the engine.
public struct MigrationInputs: Sendable {
    public let policy: EffectivePolicy
    /// Suites the verified current manifest lists as killed. Pass as `killed:`.
    public let killed: Set<SuiteID>
    /// The compiled floor or the verified current manifest's `minimumClass`, whichever
    /// is stricter. ``RewrapMigrator/retirableSuites(_:)`` retires below this.
    public let signedFloor: SecurityClass
}
