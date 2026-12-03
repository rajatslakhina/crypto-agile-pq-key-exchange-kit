import Foundation
import XCTest
@testable import CryptoAgility

final class EffectivePolicyTests: XCTestCase {
    private func evaluate(
        _ m: SuiteManifest,
        floor: SecurityClass = .classical,
        tombstones: Set<SuiteID> = [],
        registry: SuiteRegistry = .standard,
        now: Date = t0
    ) -> EffectivePolicy {
        EffectivePolicy.evaluate(manifest: m, floor: floor, tombstones: tombstones, registry: registry, now: now)
    }

    func testManifestOrderIsTheRankingForActiveSuites() {
        XCTAssertEqual(evaluate(manifest(1, [(hybrid, .active), (classical, .active)])).ranking, [hybrid, classical])
        XCTAssertEqual(evaluate(manifest(1, [(classical, .active), (hybrid, .active)])).ranking, [classical, hybrid])
    }

    func testSuitesUnknownToTheBuildOrAbsentFromTheManifestAreDenied() {
        let p = evaluate(manifest(1, [("future.suite", .active), (classical, .active)]))
        XCTAssertEqual(p.ranking, [classical])
        XCTAssertFalse(p.permits(hybrid), "registered but not listed")
        XCTAssertFalse(p.permits("future.suite"), "listed but not registered")
    }

    func testDeprecatedSuitesRankBelowEveryActiveSuiteEvenWhenListedFirst() {
        let m = manifest(1, [(classical, .deprecated(sunset: t0.addingTimeInterval(10))), (hybrid, .active)])
        XCTAssertEqual(evaluate(m).ranking, [hybrid, classical])
    }

    func testDeprecatedSuiteIsUsableBeforeItsSunsetAndUnusableFromIt() {
        let sunset = t0.addingTimeInterval(100)
        let m = manifest(1, [(classical, .deprecated(sunset: sunset))])
        XCTAssertTrue(evaluate(m, now: sunset.addingTimeInterval(-1)).permits(classical))
        XCTAssertFalse(evaluate(m, now: sunset).permits(classical))
    }

    func testStaleManifestDropsDeprecatedSuitesButKeepsActiveOnes() {
        let m = manifest(1, expires: t0.addingTimeInterval(50), [(hybrid, .active), (classical, .deprecated(sunset: t0.addingTimeInterval(1_000)))])
        let fresh = evaluate(m, now: t0)
        let stale = evaluate(m, now: t0.addingTimeInterval(50))
        XCTAssertFalse(fresh.isStale)
        XCTAssertEqual(fresh.ranking, [hybrid, classical])
        XCTAssertTrue(stale.isStale)
        XCTAssertEqual(stale.ranking, [hybrid])
    }

    func testFloorExcludesSuitesBelowIt() {
        let m = manifest(1, [(hybrid, .active), (classical, .active)])
        XCTAssertEqual(evaluate(m, floor: .hybridPostQuantum).ranking, [hybrid])
    }

    func testKilledAndTombstonedSuitesAreExcluded() {
        XCTAssertEqual(evaluate(manifest(1, [(hybrid, .active), (classical, .killed)])).ranking, [hybrid])
        XCTAssertEqual(evaluate(manifest(1, [(hybrid, .active), (classical, .active)]), tombstones: [classical]).ranking, [hybrid])
    }

    func testFirstOfDuplicateEntriesWins() {
        XCTAssertEqual(evaluate(manifest(1, [(classical, .killed), (classical, .active), (hybrid, .active)])).ranking, [hybrid])
        XCTAssertEqual(evaluate(manifest(1, [(classical, .active), (classical, .killed)])).ranking, [classical])
    }

    func testPreferredIsTheFirstRankedSuiteOrNilWhenNothingIsUsable() {
        XCTAssertEqual(evaluate(manifest(1, [(hybrid, .active), (classical, .active)])).preferred, hybrid)
        XCTAssertNil(evaluate(manifest(1, [(classical, .killed)])).preferred)
    }
}
