import CryptoAgility
@testable import CryptoAgilityUI
import XCTest

/// The demo's screens are driven entirely by `LabScenario`; these tests pin what each
/// screen claims, by running the same code the app runs.
final class LabScenarioTests: XCTestCase {
    private func row(_ rows: [LabRow], _ id: String, file: StaticString = #filePath, line: UInt = #line) throws -> LabRow {
        try XCTUnwrap(rows.first { $0.id == id }, "missing row \(id)", file: file, line: line)
    }

    func testNegotiationMatrixShowsTheMigrationStoryEndToEnd() async throws {
        let rows = try await LabScenario(configuration: LabConfiguration()).negotiationRows()
        XCTAssertEqual(rows.count, 7)

        XCTAssertEqual(try row(rows, "current-0").verdict, .delivered)
        XCTAssertEqual(try row(rows, "current-0").suite, X25519ClassicalSuite.id)
        for id in ["current-1", "current-2"] {
            XCTAssertEqual(try row(rows, id).verdict, .delivered)
            XCTAssertEqual(try row(rows, id).suite, XWingHybridSuite.id, id)
            XCTAssertTrue(try row(rows, id).detail.contains("X-Wing"), id)
        }
        XCTAssertEqual(try row(rows, "legacy-1").suite, X25519ClassicalSuite.id)
        XCTAssertNil(try row(rows, "legacy-2").suite)
        XCTAssertEqual(try row(rows, "legacy-0").verdict, .delivered)
        XCTAssertEqual(try row(rows, "legacy-1").verdict, .delivered)
        XCTAssertEqual(try row(rows, "legacy-2").verdict, .refused)
        XCTAssertTrue(try row(rows, "legacy-2").detail.contains("no acceptable suite"))
        XCTAssertEqual(try row(rows, "legacy-stale").verdict, .blocked)
        XCTAssertTrue(try row(rows, "legacy-stale").detail.contains("not permitted"))
    }

    func testEveryAttackIsBlockedForTheReasonTheScreenStates() async throws {
        let rows = try await LabScenario(configuration: LabConfiguration()).attackRows()
        XCTAssertEqual(rows.count, 8)
        XCTAssertTrue(rows.allSatisfy { $0.verdict == .blocked }, rows.map(\.detail).joined(separator: "\n"))
        let expected: [String: String] = [
            "strip": "bundle digest mismatch",
            "strip-forge": "decryption failed",
            "downgrade": "downgrade detected",
            "rollback": "rollback rejected",
            "revive": "loosening(s) ignored",
            "forge-pq": "Ed25519 and ML-DSA-65 must both verify",
            "forge-classical": "Ed25519 and ML-DSA-65 must both verify",
            "tamper": "Ed25519 and ML-DSA-65 must both verify",
        ]
        for (id, phrase) in expected {
            let detail = try row(rows, id).detail
            XCTAssertTrue(detail.contains(phrase), "\(id): \(detail)")
        }
    }

    func testBackgroundWindowsMigrateEveryRecordWithoutTouchingContent() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(recordCount: 12, windowBudget: 5))
        let start = try await scenario.migrationSnapshot()
        XCTAssertEqual([start.total, start.onClassical, start.onHybrid, start.readable], [12, 12, 0, 12])
        XCTAssertEqual(start.retirable, [])

        var rewrapped: [Int] = []
        for _ in 0..<3 {
            let report = try await scenario.runWindow()
            rewrapped.append(report?.rewrapped ?? -1)
        }
        XCTAssertEqual(rewrapped, [5, 5, 2])

        let end = try await scenario.migrationSnapshot()
        XCTAssertEqual([end.onHybrid, end.onClassical, end.pending, end.contentChanged, end.readable, end.windowsRun], [12, 0, 0, 0, 12, 3])
        XCTAssertEqual(end.retirable, [X25519ClassicalSuite.id])
        XCTAssertEqual(end.killed, [X25519ClassicalSuite.id], "manifest #3's signed kill is what the migrator gets")

        // The attacks (including signed #4's revival) run on a separate device, so the
        // device under migration keeps manifest #3's signed kill.
        _ = try await scenario.attackRows()
        let afterAttacks = try await scenario.migrationSnapshot()
        XCTAssertEqual(afterAttacks.killed, [X25519ClassicalSuite.id])
        XCTAssertEqual(afterAttacks.retirable, [X25519ClassicalSuite.id])
    }

    func testCompiledHybridFloorMakesTheCurrentAppRefuseClassicalOnlyManifests() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(compiledFloor: .hybridPostQuantum, recordCount: 5, windowBudget: 5))
        let rows = try await scenario.negotiationRows()
        XCTAssertEqual(try row(rows, "current-0").verdict, .refused)
        XCTAssertEqual(try row(rows, "current-1").verdict, .delivered)
        // The data-at-rest demo must still work with a hybrid compiled floor.
        let snapshot = try await scenario.migrationSnapshot()
        XCTAssertEqual(snapshot.total, 5)
        XCTAssertEqual(snapshot.onClassical, 5)
        let report = try await scenario.runWindow()
        XCTAssertEqual(report?.rewrapped, 5)
    }

    func testConcurrentFirstCallsShareOnePreparationAndAttacksAreComputedOnce() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(recordCount: 4))
        async let negotiation = scenario.negotiationRows()
        async let attacks = scenario.attackRows()
        async let again = scenario.attackRows()
        let (n, a, b) = try await (negotiation, attacks, again)
        let completed = await scenario.completedPreparations
        XCTAssertEqual(completed, 1, "concurrent first calls share one preparation")
        XCTAssertEqual(n.count, 7)
        XCTAssertEqual(a.count, 8)
        XCTAssertEqual(a, b)
        XCTAssertTrue(a.allSatisfy { $0.verdict == .blocked })
        let third = try await scenario.attackRows()
        XCTAssertEqual(third, a)
        let runs = await scenario.completedAttackRuns
        XCTAssertEqual(runs, 1, "three calls share one memoised attack run")
    }

    func testConcurrentWindowAndSnapshotSeedOnceAndNeverReportChangedContent() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(recordCount: 6, windowBudget: 6))
        async let report = scenario.runWindow()
        async let snapshot = scenario.migrationSnapshot()
        let (window, _) = try await (report, snapshot)
        let after = try await scenario.migrationSnapshot()
        let passes = await scenario.seedingPasses
        XCTAssertEqual(passes, 1, "concurrent first calls must share one seeding pass")
        XCTAssertEqual(window?.rewrapped, 6)
        XCTAssertEqual(after.onHybrid, 6)
        XCTAssertEqual(after.total, 6)
        XCTAssertEqual(after.contentChanged, 0)
        XCTAssertEqual(after.readable, 6)
    }

    func testNegativeCountsSetAfterInitialisationDoNotTrap() async throws {
        var configuration = LabConfiguration(recordCount: 3, windowBudget: 3)
        configuration.recordCount = -10
        configuration.windowBudget = -10
        let scenario = try LabScenario(configuration: configuration)
        let snapshot = try await scenario.migrationSnapshot()
        XCTAssertEqual(snapshot.total, 0)
        let report = try await scenario.runWindow()
        XCTAssertEqual(report?.rewrapped, 0)
    }

    func testRecordCountIsCappedSoTheLabCannotGrowWithoutBound() {
        XCTAssertEqual(LabConfiguration(recordCount: 10_000_000).recordCount, LabConfiguration.maximumRecordCount)
        XCTAssertEqual(LabConfiguration.maximumRecordCount, 10_000)
    }

    /// `recordCount` is a `var`, so the cap must also hold where records are seeded.
    func testRecordCountSetPastTheCapAfterInitialisationIsCappedWhereRecordsAreSeeded() async throws {
        var configuration = LabConfiguration(recordCount: 1, windowBudget: 0)
        configuration.recordCount = LabConfiguration.maximumRecordCount + 1
        let snapshot = try await LabScenario(configuration: configuration).migrationSnapshot()
        XCTAssertEqual(snapshot.total, LabConfiguration.maximumRecordCount)
    }

    /// Checks that a failed attempt removes itself and that a retry completes exactly
    /// once. The stronger no-double-run property follows by construction:
    /// `preparationAttempt` is the only code that clears the memo, and it does so
    /// before completing, while the memo still points at it.
    func testFailedPreparationIsRetriedOnceEvenUnderConcurrentRetries() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(recordCount: 2))
        await scenario.injectPreparationFailures(1)
        async let a = scenario.negotiationRows()
        async let b = scenario.negotiationRows()
        let aRows = try? await a
        let bRows = try? await b
        // The injected failure is seen by whoever joined the failing attempt (at least
        // one caller). A caller that arrives after that attempt removed itself gets a
        // fresh attempt instead; either way only one attempt may complete.
        XCTAssertTrue(aRows == nil || bRows == nil, "the injected failure must surface")

        async let c = scenario.negotiationRows()
        async let d = scenario.attackRows()
        let (rows, attacks) = try await (c, d)
        XCTAssertEqual(rows.count, 7)
        XCTAssertTrue(attacks.allSatisfy { $0.verdict == .blocked })
        let completed = await scenario.completedPreparations
        XCTAssertEqual(completed, 1, "concurrent retries share one preparation; a second would replay #2 into a rollback")
    }

    func testAttackRowsRetryAFailedPreparationInsteadOfCachingIt() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(recordCount: 1))
        await scenario.injectPreparationFailures(1)
        let first = try? await scenario.attackRows()
        XCTAssertNil(first)
        let second = try await scenario.attackRows()
        XCTAssertEqual(second.count, 8)
        XCTAssertTrue(second.allSatisfy { $0.verdict == .blocked })
    }

    func testCustomClockInThePastStillProducesTheFullScenario() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(recordCount: 2), now: Date(timeIntervalSince1970: 0))
        let rows = try await scenario.attackRows()
        XCTAssertEqual(rows.count, 8)
        XCTAssertTrue(rows.allSatisfy { $0.verdict == .blocked }, rows.map(\.detail).joined(separator: "\n"))
        let negotiation = try await scenario.negotiationRows()
        XCTAssertEqual(negotiation.count, 7)
    }

    func testConfigurationClampsNegativeCountsToZero() {
        let configuration = LabConfiguration(recordCount: -3, windowBudget: Int.min)
        XCTAssertEqual(configuration.recordCount, 0)
        XCTAssertEqual(configuration.windowBudget, 0)
    }

    func testFailedAttackRunIsRetriedNotCached() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(recordCount: 1))
        await scenario.injectAttackFailures(1)
        let first = try? await scenario.attackRows()
        XCTAssertNil(first)
        let second = try await scenario.attackRows()
        XCTAssertEqual(second.count, 8)
        XCTAssertTrue(second.allSatisfy { $0.verdict == .blocked })
        let runs = await scenario.completedAttackRuns
        XCTAssertEqual(runs, 1)
    }

    func testFailedSeedingIsRetriedNotCached() async throws {
        let scenario = try LabScenario(configuration: LabConfiguration(recordCount: 3))
        await scenario.injectSeedingFailures(1)
        let first = try? await scenario.migrationSnapshot()
        XCTAssertNil(first)
        let second = try await scenario.migrationSnapshot()
        XCTAssertEqual(second.total, 3)
        let passes = await scenario.seedingPasses
        XCTAssertEqual(passes, 1, "only the successful pass counts")
    }
}
