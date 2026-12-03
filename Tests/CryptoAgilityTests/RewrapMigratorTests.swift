import CryptoKit
import Foundation
import XCTest
@testable import CryptoAgility

final class RewrapMigratorTests: XCTestCase {
    private var device: Keyring!
    private var protector: RecordProtector!
    private let classicalEra = policy([classical], sequence: 1)
    private let afterKill = policy([hybrid], sequence: 3, floor: .hybridPostQuantum)

    override func setUpWithError() throws {
        device = try Keyring(ownerID: "device", suites: [hybrid, classical])
        protector = RecordProtector(keyring: device)
    }

    /// Seeds `count` classical-era records and returns their content ciphertext by id.
    @discardableResult
    private func seed(_ store: InMemoryRecordStore, count: Int) async throws -> [String: Data] {
        var content: [String: Data] = [:]
        for index in 0..<count {
            let record = try protector.protect(Data("note \(index)".utf8), id: "r\(index)", policy: classicalEra)
            await store.insert(record)
            content[record.id] = record.sealedContent
        }
        return content
    }

    private func report(_ result: RewrapMigrator.WindowResult, file: StaticString = #filePath, line: UInt = #line) throws -> MigrationReport {
        guard case .ran(let report) = result else {
            XCTFail("expected the window to run", file: file, line: line)
            throw CryptoAgilityError.noWritableSuite
        }
        return report
    }

    // MARK: Records

    func testProtectedRecordReadsBackItsPlaintextUnderEachSuite() throws {
        for suite in [hybrid, classical] {
            let record = try protector.protect(Data("hello".utf8), id: "a", policy: policy([suite]))
            XCTAssertEqual(record.wrap.suite, suite)
            XCTAssertEqual(try protector.read(record), Data("hello".utf8))
        }
    }

    func testAWrapMovedOntoAnotherRecordDoesNotOpen() throws {
        let a = try protector.protect(Data("a".utf8), id: "a", policy: afterKill)
        let b = try protector.protect(Data("b".utf8), id: "b", policy: afterKill)
        let swapped = ProtectedRecord(id: b.id, wrap: a.wrap, sealedContent: b.sealedContent)
        XCTAssertThrows(.decryptionFailed(hybrid), try protector.read(swapped))
    }

    func testTamperedContentReportsTheReservedContentIDRatherThanASuite() throws {
        let record = try protector.protect(Data("hello".utf8), id: "a", policy: afterKill)
        var bytes = record.sealedContent
        bytes[bytes.startIndex] ^= 0xFF
        let tampered = ProtectedRecord(id: record.id, wrap: record.wrap, sealedContent: bytes)
        XCTAssertThrows(.decryptionFailed(.recordContent), try protector.read(tampered))
        XCTAssertNil(SuiteRegistry.standard.suite(.recordContent), "reserved ids are never registered")
    }

    func testProtectRefusesWhenThePolicyPermitsNothing() {
        XCTAssertThrows(.noWritableSuite, try protector.protect(Data(), id: "a", policy: policy([])))
    }

    // MARK: Migration

    func testFullMigrationMovesEveryWrapAndNeverRewritesContent() async throws {
        let store = InMemoryRecordStore()
        let content = try await seed(store, count: 12)
        let migrator = RewrapMigrator(store: store, protector: protector)

        let r = try report(try await migrator.runWindow(policy: afterKill, budget: 100))
        XCTAssertEqual(r.notPermitted, 0)
        XCTAssertEqual(r.target, hybrid)
        XCTAssertEqual(r.rewrapped, 12)
        XCTAssertEqual(r.remaining, 0)
        XCTAssertEqual(r.stopReason, .completed)

        let records = await store.allRecords()
        XCTAssertEqual(records.count, 12)
        for record in records {
            XCTAssertEqual(record.wrap.suite, hybrid)
            XCTAssertNil(record.pendingWrap)
            XCTAssertEqual(record.sealedContent, content[record.id], "content ciphertext must be byte-identical")
            XCTAssertEqual(try protector.read(record), Data("note \(record.id.dropFirst())".utf8))
        }
    }

    func testBudgetBoundsEachWindowAndRemainingIsExact() async throws {
        let store = InMemoryRecordStore()
        try await seed(store, count: 10)
        let migrator = RewrapMigrator(store: store, protector: protector)

        let first = try report(try await migrator.runWindow(policy: afterKill, budget: 4))
        XCTAssertEqual([first.rewrapped, first.remaining], [4, 6])
        XCTAssertEqual(first.stopReason, .budgetExhausted)
        let second = try report(try await migrator.runWindow(policy: afterKill, budget: 4))
        XCTAssertEqual([second.rewrapped, second.remaining], [4, 2])
        let third = try report(try await migrator.runWindow(policy: afterKill, budget: 4))
        XCTAssertEqual([third.rewrapped, third.remaining], [2, 0])
        XCTAssertEqual(third.stopReason, .completed)
        let onHybrid = await store.allRecords().filter { $0.wrap.suite == hybrid }.count
        XCTAssertEqual(onHybrid, 10)
    }

    func testZeroAndNegativeBudgetsChangeNothing() async throws {
        let store = InMemoryRecordStore()
        try await seed(store, count: 3)
        let before = await store.allRecords()
        let migrator = RewrapMigrator(store: store, protector: protector)
        for budget in [0, -5, Int.min] {
            let r = try report(try await migrator.runWindow(policy: afterKill, budget: budget))
            XCTAssertEqual([r.rewrapped, r.remaining], [0, 3])
        }
        let after = await store.allRecords()
        XCTAssertEqual(after, before)
    }

    func testEmptyStoreCompletesWithNothingToDo() async throws {
        let r = try report(try await RewrapMigrator(store: InMemoryRecordStore(), protector: protector).runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual(r, MigrationReport(target: hybrid))
    }

    func testPolicyWithNoWritableSuiteThrowsInsteadOfGuessing() async throws {
        let store = InMemoryRecordStore()
        try await seed(store, count: 1)
        let migrator = RewrapMigrator(store: store, protector: protector)
        await assertThrowsAsync(.noWritableSuite) { try await migrator.runWindow(policy: policy([]), budget: 10) }
    }

    /// The deliberately broken implementation for the verify-before-write claim: a
    /// target suite whose `seal` emits garbage. Nothing may be staged or committed,
    /// and every record must stay readable under its old wrap.
    func testBrokenTargetSuiteIsCaughtByVerificationAndNothingIsWritten() async throws {
        let registry = SuiteRegistry([GarbageSealingSuite(), X25519ClassicalSuite()])
        let keys = try Keyring(ownerID: "device", suites: [hybrid, classical], registry: registry)
        let brokenProtector = RecordProtector(keyring: keys, registry: registry)
        let store = InMemoryRecordStore()
        for index in 0..<3 {
            await store.insert(try brokenProtector.protect(Data("n\(index)".utf8), id: "r\(index)", policy: classicalEra))
        }
        let before = await store.allRecords()

        let r = try report(try await RewrapMigrator(store: store, protector: brokenProtector).runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual(r.rewrapped, 0)
        XCTAssertEqual(r.failures, ["r0": .rewrapVerificationFailed(recordID: "r0"), "r1": .rewrapVerificationFailed(recordID: "r1"), "r2": .rewrapVerificationFailed(recordID: "r2")])
        XCTAssertEqual(r.remaining, 3)
        let after = await store.allRecords()
        XCTAssertEqual(after, before)
        for record in after { XCTAssertNoThrow(try brokenProtector.read(record)) }
    }

    func testWindowKilledBetweenStageAndCommitIsRecoveredByTheNextWindow() async throws {
        let inner = InMemoryRecordStore()
        try await seed(inner, count: 5)
        let faulty = FaultInjectingStore(inner: inner, failCommits: 2)
        let migrator = RewrapMigrator(store: faulty, protector: protector)

        let first = try report(try await migrator.runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual(first.rewrapped, 3)
        XCTAssertEqual(first.failures, ["r0": .storeFailed(recordID: "r0"), "r1": .storeFailed(recordID: "r1")])
        let pendingAfterFirst = await inner.allRecords().filter { $0.pendingWrap != nil }.map(\.id)
        XCTAssertEqual(pendingAfterFirst, ["r0", "r1"])

        let second = try report(try await migrator.runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual(second.recoveredPending, 2)
        XCTAssertEqual(second.rewrapped, 0)
        XCTAssertEqual(second.remaining, 0)
        for record in await inner.allRecords() {
            XCTAssertEqual(record.wrap.suite, hybrid)
            XCTAssertNil(record.pendingWrap)
            XCTAssertNoThrow(try protector.read(record))
        }
    }

    func testPendingWrapThatOpensToADifferentKeyIsDiscardedAndRedone() async throws {
        let store = InMemoryRecordStore()
        try await seed(store, count: 1)
        let bogus = try protector.wrap(SymmetricKey(size: .bits256), recordID: "r0", suite: hybrid)
        await store.stagePendingWrap(bogus, for: "r0")

        let r = try report(try await RewrapMigrator(store: store, protector: protector).runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual([r.discardedPending, r.recoveredPending, r.rewrapped], [1, 0, 1])
        let fetched = await store.record("r0")
        let record = try XCTUnwrap(fetched)
        XCTAssertEqual(try protector.read(record), Data("note 0".utf8))
    }

    func testFailedDiscardIsRecordedForThatRecordAndTheWindowCarriesOn() async throws {
        let inner = InMemoryRecordStore()
        try await seed(inner, count: 3)
        let bogus = try protector.wrap(SymmetricKey(size: .bits256), recordID: "r0", suite: hybrid)
        await inner.stagePendingWrap(bogus, for: "r0")

        let r = try report(try await RewrapMigrator(store: DiscardFailingStore(inner: inner), protector: protector).runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual(r.failures, ["r0": .storeFailed(recordID: "r0")])
        XCTAssertEqual([r.rewrapped, r.remaining], [2, 1])
        XCTAssertEqual(r.stopReason, .completed)
    }

    func testFailedDiscardOnAnAlreadyMigratedRecordIsNotCountedAsRemaining() async throws {
        let inner = InMemoryRecordStore()
        let record = try protector.protect(Data("x".utf8), id: "r0", policy: afterKill)
        await inner.insert(record)
        let dek = try protector.unwrap(record.wrap, recordID: "r0")
        await inner.stagePendingWrap(try protector.wrap(dek, recordID: "r0", suite: classical), for: "r0")

        let r = try report(try await RewrapMigrator(store: DiscardFailingStore(inner: inner), protector: protector).runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual(r.failures, ["r0": .storeFailed(recordID: "r0")])
        XCTAssertEqual(r.remaining, 0, "the record is already on the target suite")
        XCTAssertEqual(r.notPermitted, 0)
    }

    func testDiscardingAStalePendingWrapCountsAgainstTheBudget() async throws {
        let store = InMemoryRecordStore()
        let record = try protector.protect(Data("x".utf8), id: "r0", policy: afterKill)
        await store.insert(record)
        let dek = try protector.unwrap(record.wrap, recordID: "r0")
        let stale = try protector.wrap(dek, recordID: "r0", suite: classical)
        await store.stagePendingWrap(stale, for: "r0")

        let r = try report(try await RewrapMigrator(store: store, protector: protector).runWindow(policy: afterKill, budget: 0))
        XCTAssertEqual(r.discardedPending, 0, "a budget of zero means zero writes")
        XCTAssertEqual(r.stopReason, .budgetExhausted)
        let pending = await store.record("r0")?.pendingWrap
        XCTAssertEqual(pending, stale)
    }

    func testPendingWrapForAStaleTargetIsDiscarded() async throws {
        let store = InMemoryRecordStore()
        let record = try protector.protect(Data("x".utf8), id: "r0", policy: afterKill)
        await store.insert(record)
        let dek = try protector.unwrap(record.wrap, recordID: "r0")
        await store.stagePendingWrap(try protector.wrap(dek, recordID: "r0", suite: classical), for: "r0")

        let r = try report(try await RewrapMigrator(store: store, protector: protector).runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual([r.discardedPending, r.rewrapped, r.remaining], [1, 0, 0])
        let stored = await store.record("r0")
        XCTAssertNil(stored?.pendingWrap)
        XCTAssertEqual(stored?.wrap.suite, hybrid)
    }

    func testValidPendingWrapIsLeftAloneWhenTheBudgetIsSpent() async throws {
        let inner = InMemoryRecordStore()
        try await seed(inner, count: 1)
        _ = try await RewrapMigrator(store: FaultInjectingStore(inner: inner, failCommits: 1), protector: protector).runWindow(policy: afterKill, budget: 10)
        let staged = await inner.record("r0")?.pendingWrap
        XCTAssertNotNil(staged)

        let r = try report(try await RewrapMigrator(store: inner, protector: protector).runWindow(policy: afterKill, budget: 0))
        XCTAssertEqual([r.recoveredPending, r.discardedPending, r.remaining, r.notPermitted], [0, 0, 1, 0])
        XCTAssertEqual(r.stopReason, .budgetExhausted)
        let stillStaged = await inner.record("r0")?.pendingWrap
        XCTAssertEqual(stillStaged, staged)
    }

    /// The deliberately broken input for the "no downgrade of data at rest" claim: a
    /// validly signed manifest that ranks classical above X-Wing with a classical floor.
    func testReRankPreferringAWeakerSuiteNeverDowngradesStoredData() async throws {
        let store = InMemoryRecordStore()
        for index in 0..<3 {
            await store.insert(try protector.protect(Data("h\(index)".utf8), id: "h\(index)", policy: afterKill))
        }
        let before = await store.allRecords()
        let reRanked = policy([classical, hybrid], sequence: 9, floor: .classical)
        let migrator = RewrapMigrator(store: store, protector: protector)

        let r = try report(try await migrator.runWindow(policy: reRanked, budget: 100))
        XCTAssertEqual(r.target, classical)
        XCTAssertEqual([r.rewrapped, r.remaining, r.notPermitted], [0, 0, 0], "X-Wing is still permitted, so nothing is reported as left on an unpermitted suite")
        let after = await store.allRecords()
        XCTAssertEqual(after, before, "records under the stronger, still-permitted suite stay there")
    }

    /// A pending wrap staged under an earlier policy (here: when X-Wing wasn't
    /// permitted) must not be committed once committing it would be a downgrade.
    func testValidPendingWrapThatWouldDowngradeIsDiscardedNotCommitted() async throws {
        let store = InMemoryRecordStore()
        let record = try protector.protect(Data("x".utf8), id: "r0", policy: afterKill)
        await store.insert(record)
        let dek = try protector.unwrap(record.wrap, recordID: "r0")
        await store.stagePendingWrap(try protector.wrap(dek, recordID: "r0", suite: classical), for: "r0")
        let reRanked = policy([classical, hybrid], sequence: 9, floor: .classical)

        let r = try report(try await RewrapMigrator(store: store, protector: protector).runWindow(policy: reRanked, budget: 10))
        XCTAssertEqual(r.target, classical)
        XCTAssertEqual([r.recoveredPending, r.discardedPending, r.rewrapped, r.remaining], [0, 1, 0, 0])
        let stored = await store.record("r0")
        XCTAssertEqual(stored?.wrap.suite, hybrid)
        XCTAssertNil(stored?.pendingWrap)
    }

    func testRecordsMoveDownOnlyWhenTheirSuiteIsKilled() async throws {
        let store = InMemoryRecordStore()
        await store.insert(try protector.protect(Data("x".utf8), id: "r0", policy: afterKill))
        let hybridKilled = policy([classical], sequence: 9, floor: .classical)
        let migrator = RewrapMigrator(store: store, protector: protector)

        let withoutKill = try report(try await migrator.runWindow(policy: hybridKilled, budget: 10))
        XCTAssertEqual([withoutKill.rewrapped, withoutKill.remaining], [0, 0], "not permitted is not enough to move down")
        XCTAssertEqual(withoutKill.notPermitted, 1, "the record that stayed put is reported")
        let untouched = await store.record("r0")
        XCTAssertEqual(untouched?.wrap.suite, hybrid)

        let r = try report(try await migrator.runWindow(policy: hybridKilled, killed: [hybrid], budget: 10))
        XCTAssertEqual(r.rewrapped, 1)
        XCTAssertEqual(r.notPermitted, 0)
        let record = await store.record("r0")
        XCTAssertEqual(record?.wrap.suite, classical)
        XCTAssertEqual(try protector.read(try XCTUnwrap(record)), Data("x".utf8))
    }

    /// The deliberately broken input for the stolen-key case that doesn't re-rank: a
    /// validly signed manifest that deprecates X-Wing with a past sunset (so it drops
    /// out of the ranking) and leaves classical active. Stored X-Wing data stays put.
    func testDeprecatingTheStrongerSuiteDoesNotDowngradeStoredData() async throws {
        let signer = try ManifestSigner()
        let clock = TestClock()
        let engine = try PolicyEngine(
            trustAnchors: [try signer.trustAnchor()],
            baseline: try signer.sign(manifest(1, [(hybrid, .active), (classical, .active)])),
            compiledFloor: .classical,
            store: InMemoryPolicyStateStore(),
            clock: { clock.now }
        )
        let store = InMemoryRecordStore()
        let initial = await engine.effectivePolicy()
        for index in 0..<3 {
            await store.insert(try protector.protect(Data("h\(index)".utf8), id: "h\(index)", policy: initial))
        }
        let before = await store.allRecords()
        XCTAssertEqual(Set(before.map(\.wrap.suite)), [hybrid])

        _ = try await engine.accept(signer.sign(manifest(2, [(hybrid, .deprecated(sunset: .distantPast)), (classical, .active)])))
        let inputs = await engine.migrationInputs()
        XCTAssertEqual(inputs.policy.ranking, [classical])
        XCTAssertEqual(inputs.killed, [])

        let r = try report(try await RewrapMigrator(store: store, protector: protector).runWindow(policy: inputs.policy, killed: inputs.killed, budget: 100))
        XCTAssertEqual(r.target, classical)
        XCTAssertEqual([r.rewrapped, r.remaining, r.notPermitted], [0, 0, 3])
        let after = await store.allRecords()
        XCTAssertEqual(after, before, "a deprecation is not a reason to move data down")
        for record in after { XCTAssertNoThrow(try protector.read(record)) }
    }

    // MARK: Concurrency and cancellation

    func testSecondWindowWhileOneIsSuspendedReturnsAlreadyRunning() async throws {
        let inner = InMemoryRecordStore()
        try await seed(inner, count: 4)
        let gated = GatedStore(inner: inner)
        let migrator = RewrapMigrator(store: gated, protector: protector)
        let afterKill = self.afterKill

        let first = Task { try await migrator.runWindow(policy: afterKill, budget: 10) }
        await gated.waitUntilEntered()
        let second = try await migrator.runWindow(policy: afterKill, budget: 10)
        XCTAssertEqual(second, .alreadyRunning)

        await gated.open()
        let r = try report(try await first.value)
        XCTAssertEqual(r.rewrapped, 4)
        // The guard resets afterwards.
        let third = try report(try await migrator.runWindow(policy: afterKill, budget: 10))
        XCTAssertEqual(third.rewrapped, 0)
    }

    func testCancellationStopsTheWindowAndALaterWindowFinishes() async throws {
        let inner = InMemoryRecordStore()
        try await seed(inner, count: 10)
        let migrator = RewrapMigrator(store: CancellingStore(inner: inner, cancelOnFetch: 3), protector: protector)
        let afterKill = self.afterKill

        let cancelled = try report(try await Task { try await migrator.runWindow(policy: afterKill, budget: 100) }.value)
        XCTAssertEqual(cancelled.stopReason, .cancelled)
        XCTAssertEqual(cancelled.rewrapped, 3)
        XCTAssertEqual(cancelled.unscanned, 7)

        let resumed = try report(try await RewrapMigrator(store: inner, protector: protector).runWindow(policy: afterKill, budget: 100))
        XCTAssertEqual(resumed.rewrapped, 7)
        XCTAssertEqual(resumed.stopReason, .completed)
    }

    // MARK: Key retirement

    /// Only permanently unusable suites are retirable: killed (a signed kill from
    /// `migrationInputs()`) or below the floor. Deprecated, unlisted or stale-dropped suites may be permitted again.
    func testOnlyKilledOrBelowFloorSuitesAreRetirable() async throws {
        let migrator = RewrapMigrator(store: InMemoryRecordStore(), protector: protector)
        // classical unlisted, floor classical: not retirable (a later manifest may list it again)
        let unlisted = try await migrator.retirableSuites(policy: policy([hybrid], sequence: 2, floor: .classical))
        XCTAssertEqual(unlisted, [])
        // the same, but the signed manifest kills classical
        let killed = try await migrator.retirableSuites(policy: policy([hybrid], sequence: 2, floor: .classical), killed: [classical])
        XCTAssertEqual(killed, [classical])
        // below the floor: retirable, even while the manifest is stale
        let stale = EffectivePolicy(manifestSequence: 3, floor: .hybridPostQuantum, isStale: true, ranking: [hybrid])
        let belowFloor = try await migrator.retirableSuites(policy: stale)
        XCTAssertEqual(belowFloor, [classical])
        // a killed suite that is somehow still permitted is never reported
        let permitted = try await migrator.retirableSuites(policy: policy([hybrid, classical]), killed: [classical])
        XCTAssertEqual(permitted, [])
    }

    func testSuiteBecomesRetirableOnlyOnceNoRecordReferencesIt() async throws {
        let store = InMemoryRecordStore()
        try await seed(store, count: 6)
        let migrator = RewrapMigrator(store: store, protector: protector)

        let before = try await migrator.retirableSuites(policy: afterKill)
        XCTAssertEqual(before, [])
        _ = try await migrator.runWindow(policy: afterKill, budget: 3)
        let midway = try await migrator.retirableSuites(policy: afterKill)
        XCTAssertEqual(midway, [])
        _ = try await migrator.runWindow(policy: afterKill, budget: 3)
        let done = try await migrator.retirableSuites(policy: afterKill)
        XCTAssertEqual(done, [classical])
    }

    /// A tombstone planted in stored state for a suite the signed manifest only
    /// deprecated: no tamper flag fires (the ranking is unchanged), but
    /// `migrationInputs()` still ignores it, so no record moves down and the key isn't
    /// reported as safe to destroy. A signed kill does count.
    func testPlantedTombstoneNeverMovesDataDownOrRetiresAKey() async throws {
        let signer = try ManifestSigner()
        let clock = TestClock()
        let deprecated = try signer.sign(manifest(2, [(hybrid, .deprecated(sunset: .distantPast)), (classical, .active)]))
        let planted = PolicyState(manifest: deprecated, tombstones: [hybrid], floor: .classical, highestSequence: 2)
        let engine = try PolicyEngine(
            trustAnchors: [try signer.trustAnchor()],
            baseline: try signer.sign(manifest(1, [(hybrid, .active), (classical, .active)])),
            compiledFloor: .classical,
            store: InMemoryPolicyStateStore(planted),
            clock: { clock.now }
        )
        let flagged = await engine.ratchetsOverrideManifest
        XCTAssertFalse(flagged, "the planted tombstone doesn't change the ranking, so the flag can't see it")
        let inputs = await engine.migrationInputs()
        XCTAssertEqual(inputs.killed, [])

        let store = InMemoryRecordStore()
        await store.insert(try protector.protect(Data("x".utf8), id: "r0", policy: afterKill))
        let migrator = RewrapMigrator(store: store, protector: protector)
        let r = try report(try await migrator.runWindow(policy: inputs.policy, killed: inputs.killed, budget: 10))
        XCTAssertEqual([r.rewrapped, r.notPermitted], [0, 1])
        let record = await store.record("r0")
        XCTAssertEqual(record?.wrap.suite, hybrid)
        let retirable = try await migrator.retirableSuites(policy: inputs.policy, killed: inputs.killed)
        XCTAssertEqual(retirable, [], "the X-Wing key is still referenced and only deprecated")

        _ = try await engine.accept(signer.sign(manifest(3, [(hybrid, .killed), (classical, .active)])))
        let afterSignedKill = await engine.migrationInputs()
        XCTAssertEqual(afterSignedKill.killed, [hybrid])
        let moved = try report(try await migrator.runWindow(policy: afterSignedKill.policy, killed: afterSignedKill.killed, budget: 10))
        XCTAssertEqual(moved.rewrapped, 1)
    }

    /// The reverse tampering: the stored manifest kills X-Wing but its tombstone was
    /// deleted from stored state. No flag can see it (the `.killed` status already
    /// excludes X-Wing), so the kill must come from the signed manifest itself.
    func testDeletedTombstoneForASignedKillStillCountsAsKilled() async throws {
        let signer = try ManifestSigner()
        let clock = TestClock()
        let killing = try signer.sign(manifest(2, [(hybrid, .killed), (classical, .active)]))
        let tampered = InMemoryPolicyStateStore(PolicyState(manifest: killing, tombstones: [], floor: .classical, highestSequence: 2))
        let engine = try PolicyEngine(
            trustAnchors: [try signer.trustAnchor()],
            baseline: try signer.sign(manifest(1, [(hybrid, .active), (classical, .active)])),
            compiledFloor: .classical,
            store: tampered,
            clock: { clock.now }
        )
        let healed = await engine.tombstones
        XCTAssertEqual(healed, [hybrid], "the verified manifest's kills are re-tombstoned on launch")
        let inputs = await engine.migrationInputs()
        XCTAssertEqual(inputs.killed, [hybrid])

        let store = InMemoryRecordStore()
        await store.insert(try protector.protect(Data("x".utf8), id: "r0", policy: afterKill))
        let r = try report(try await RewrapMigrator(store: store, protector: protector).runWindow(policy: inputs.policy, killed: inputs.killed, budget: 10))
        XCTAssertEqual([r.rewrapped, r.notPermitted], [1, 0])
        let record = await store.record("r0")
        XCTAssertEqual(record?.wrap.suite, classical)
    }

    /// A stored floor raised above the signed one never marks a key safe to destroy
    /// through the signed-inputs form, even though no tamper flag fires.
    func testPlantedStoredFloorNeverMarksAKeySafeToDestroy() async throws {
        let signer = try ManifestSigner()
        let clock = TestClock()
        let current = try signer.sign(manifest(2, [(hybrid, .active), (classical, .deprecated(sunset: .distantPast))]))
        let planted = InMemoryPolicyStateStore(PolicyState(manifest: current, tombstones: [], floor: .hybridPostQuantum, highestSequence: 2))
        let engine = try PolicyEngine(
            trustAnchors: [try signer.trustAnchor()],
            baseline: try signer.sign(manifest(1, [(hybrid, .active), (classical, .active)])),
            compiledFloor: .classical,
            store: planted,
            clock: { clock.now }
        )
        let flagged = await engine.ratchetsOverrideManifest
        XCTAssertFalse(flagged, "classical is already out of the ranking, so the planted floor changes nothing visible")
        let inputs = await engine.migrationInputs()
        XCTAssertEqual(inputs.signedFloor, .classical)

        let migrator = RewrapMigrator(store: InMemoryRecordStore(), protector: protector)
        let signedOnly = try await migrator.retirableSuites(inputs)
        XCTAssertEqual(signedOnly, [])
        let viaStoredFloor = try await migrator.retirableSuites(policy: inputs.policy, killed: inputs.killed)
        XCTAssertEqual(viaStoredFloor, [classical], "the policy-based form reads the stored floor, as documented")
    }

    /// A check that overlaps a running window could miss a record the window moves
    /// onto a suite, so it reports nothing (`[]`); the window is not blocked.
    func testRetirementCheckDuringARunningWindowReportsNothing() async throws {
        let gated = GatedStore(inner: InMemoryRecordStore())
        let migrator = RewrapMigrator(store: gated, protector: protector)
        let afterKill = self.afterKill

        let window = Task { try await migrator.runWindow(policy: afterKill, budget: 10) }
        await gated.waitUntilEntered()
        let during = try await migrator.retirableSuites(policy: afterKill, killed: [classical])
        XCTAssertEqual(during, [], "nothing is reported safe to destroy while a window runs")

        await gated.open()
        _ = try await window.value
        let after = try await migrator.retirableSuites(policy: afterKill, killed: [classical])
        XCTAssertEqual(after, [classical])
    }

    func testWindowStartedDuringARetirementCheckMakesItReportNothing() async throws {
        let gated = GatedStore(inner: InMemoryRecordStore())
        let migrator = RewrapMigrator(store: gated, protector: protector)
        let afterKill = self.afterKill

        let check = Task { try await migrator.retirableSuites(policy: afterKill, killed: [classical]) }
        await gated.waitUntilEntered()
        let window = try await migrator.runWindow(policy: afterKill, budget: 10)
        XCTAssertNotEqual(window, .alreadyRunning, "a check never blocks a window")

        await gated.open()
        let overlapped = try await check.value
        XCTAssertEqual(overlapped, [], "the check overlapped a window, so it reports nothing")
    }

    /// The case only the start guard covers: a window already running when the check
    /// starts, which finishes before the check does. The window counter can't see it
    /// (the window started before the check), so the check must bail out at the start.
    func testWindowThatFinishesDuringARetirementCheckStillMakesItReportNothing() async throws {
        let store = TwoGateStore(inner: InMemoryRecordStore())
        let migrator = RewrapMigrator(store: store, protector: protector)
        let afterKill = self.afterKill

        let window = Task { try await migrator.runWindow(policy: afterKill, budget: 10) }
        while !(await store.firstEntered) { await Task.yield() }

        let checkDone = Flag()
        let check = Task { () async throws -> Set<SuiteID> in
            let result = try await migrator.retirableSuites(policy: afterKill, killed: [classical])
            await checkDone.set()
            return result
        }
        // Either the check bailed out at once, or (without the start guard) it is now
        // scanning and held at the store.
        while !(await checkDone.isSet), !(await store.secondEntered) { await Task.yield() }

        await store.open(1)
        _ = try await window.value
        await store.open(2)
        let result = try await check.value
        XCTAssertEqual(result, [], "a window running when the check started makes it report nothing, even if it finished first")
    }
}
