import CryptoKit
import Foundation
import Synchronization
import XCTest
@testable import CryptoAgility

final class PolicyEngineTests: XCTestCase {
    private var signer: ManifestSigner!
    private var clock: TestClock!
    private let m1 = manifest(1, [(classical, .active)])

    override func setUpWithError() throws {
        signer = try ManifestSigner()
        clock = TestClock()
    }

    private func engine(
        baseline: SuiteManifest? = nil,
        floor: SecurityClass = .classical,
        store: any PolicyStateStore = InMemoryPolicyStateStore(),
        anchors: [ManifestTrustAnchor]? = nil
    ) throws -> PolicyEngine {
        let clock = self.clock!
        return try PolicyEngine(
            trustAnchors: anchors ?? [try signer.trustAnchor()],
            baseline: try signer.sign(baseline ?? m1),
            compiledFloor: floor,
            store: store,
            clock: { clock.now }
        )
    }

    // MARK: Signatures

    func testValidNewerManifestIsAppliedAndBecomesCurrent() async throws {
        let e = try engine()
        let outcome = try await e.accept(signer.sign(manifest(2, [(hybrid, .active)])))
        XCTAssertEqual(outcome, .applied(sequence: 2, ignored: []))
        let current = await e.currentManifest
        XCTAssertEqual(current.sequence, 2)
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid])
    }

    /// The deliberately broken input for the "both signatures required" claim:
    /// one genuine signature paired with one from an attacker's key, in each direction.
    func testManifestWithOnlyOneGenuineSignatureIsRejectedEitherWay() async throws {
        let e = try engine()
        let m2 = manifest(2, [(hybrid, .active)])
        let genuine = try signer.sign(m2)
        let forged = try ManifestSigner().sign(m2)
        let onlyClassicalGenuine = SignedManifest(payload: genuine.payload, classicalSignature: genuine.classicalSignature, postQuantumSignature: forged.postQuantumSignature)
        let onlyPostQuantumGenuine = SignedManifest(payload: genuine.payload, classicalSignature: forged.classicalSignature, postQuantumSignature: genuine.postQuantumSignature)
        await assertThrowsAsync(.manifestSignatureInvalid) { try await e.accept(onlyClassicalGenuine) }
        await assertThrowsAsync(.manifestSignatureInvalid) { try await e.accept(onlyPostQuantumGenuine) }
        let sequence = await e.currentManifest.sequence
        XCTAssertEqual(sequence, 1)
    }

    func testSignaturesFromAnUnpinnedIdentityAreRejected() async throws {
        let e = try engine()
        await assertThrowsAsync(.manifestSignatureInvalid) { try await e.accept(ManifestSigner().sign(manifest(2, [(hybrid, .active)]))) }
    }

    /// Signs with raw CryptoKit keys so the test controls whether the context prefix
    /// is included. With it, the manifest verifies (control); without it, it must not.
    func testSignaturesOverTheBarePayloadWithoutTheContextDoNotVerify() async throws {
        let ed = Curve25519.Signing.PrivateKey()
        let ml = try MLDSA65.PrivateKey()
        let anchor = try ManifestTrustAnchor(ed25519PublicKey: ed.publicKey.rawRepresentation, mldsa65PublicKey: ml.publicKey.rawRepresentation)
        func sign(_ m: SuiteManifest, withContext: Bool) throws -> SignedManifest {
            let payload = try ManifestCodec.encode(m)
            if withContext {
                let message = ManifestCodec.signingContext + payload
                return SignedManifest(payload: payload, classicalSignature: try ed.signature(for: message), postQuantumSignature: try ml.signature(for: message, context: ManifestCodec.signingContext))
            }
            return SignedManifest(payload: payload, classicalSignature: try ed.signature(for: payload), postQuantumSignature: try ml.signature(for: payload))
        }
        let clock = self.clock!
        let e = try PolicyEngine(trustAnchors: [anchor], baseline: try sign(m1, withContext: true), compiledFloor: .classical, store: InMemoryPolicyStateStore(), clock: { clock.now })
        await assertThrowsAsync(.manifestSignatureInvalid) { try await e.accept(sign(manifest(2, [(hybrid, .active)]), withContext: false)) }
        let outcome = try await e.accept(sign(manifest(2, [(hybrid, .active)]), withContext: true))
        XCTAssertEqual(outcome, .applied(sequence: 2, ignored: []))
    }

    func testSecondPinnedAnchorAllowsSigningKeyRotation() async throws {
        let next = try ManifestSigner()
        let e = try engine(anchors: [try signer.trustAnchor(), try next.trustAnchor()])
        let outcome = try await e.accept(next.sign(manifest(2, [(hybrid, .active)])))
        XCTAssertEqual(outcome, .applied(sequence: 2, ignored: []))
    }

    func testPayloadEditedAfterSigningIsRejected() async throws {
        let e = try engine()
        let genuine = try signer.sign(manifest(2, [(hybrid, .active)]))
        var edited = genuine.payload
        edited.append(0x20)
        await assertThrowsAsync(.manifestSignatureInvalid) {
            try await e.accept(SignedManifest(payload: edited, classicalSignature: genuine.classicalSignature, postQuantumSignature: genuine.postQuantumSignature))
        }
    }

    func testSignedButUnparseablePayloadIsRejectedAsMalformed() async throws {
        let e = try engine()
        await assertThrowsAsync(.manifestMalformed) { try await e.accept(self.signer.sign(payload: Data("{not json".utf8))) }
    }

    func testBaselineWithABadSignatureFailsInitialisation() throws {
        XCTAssertThrows(.manifestSignatureInvalid, try PolicyEngine(
            trustAnchors: [try ManifestSigner().trustAnchor()],
            baseline: try signer.sign(m1),
            compiledFloor: .classical,
            store: InMemoryPolicyStateStore()
        ))
    }

    // MARK: Sequencing and validity

    func testLowerSequenceIsRejectedAsRollback() async throws {
        let e = try engine()
        _ = try await e.accept(signer.sign(manifest(3, [(hybrid, .active)])))
        await assertThrowsAsync(.manifestRollback(current: 3, offered: 2)) { try await e.accept(self.signer.sign(manifest(2, [(classical, .active)]))) }
    }

    func testByteIdenticalReplayIsANoOpButADifferentManifestWithTheSameSequenceIsRejected() async throws {
        let e = try engine()
        let m2 = try signer.sign(manifest(2, [(hybrid, .active)]))
        _ = try await e.accept(m2)
        let replay = try await e.accept(m2)
        XCTAssertEqual(replay, .alreadyCurrent)
        await assertThrowsAsync(.manifestConflict(sequence: 2)) { try await e.accept(self.signer.sign(manifest(2, [(classical, .active)]))) }
    }

    func testExpiredManifestIsRejected() async throws {
        let e = try engine()
        await assertThrowsAsync(.manifestExpired) {
            try await e.accept(self.signer.sign(manifest(2, issued: t0.addingTimeInterval(-100), expires: t0, [(hybrid, .active)])))
        }
    }

    func testIssueTimeWithinSkewIsAcceptedAndBeyondSkewIsRejected() async throws {
        let e = try engine()
        let withinSkew = manifest(2, issued: t0.addingTimeInterval(299), expires: t0.addingTimeInterval(1_000), [(hybrid, .active)])
        let beyondSkew = manifest(3, issued: t0.addingTimeInterval(301), expires: t0.addingTimeInterval(1_000), [(hybrid, .active)])
        let outcome = try await e.accept(signer.sign(withinSkew))
        XCTAssertEqual(outcome, .applied(sequence: 2, ignored: []))
        await assertThrowsAsync(.manifestNotYetValid) { try await e.accept(self.signer.sign(beyondSkew)) }
    }

    func testExpiryNotAfterIssueIsMalformed() async throws {
        let e = try engine()
        await assertThrowsAsync(.manifestMalformed) {
            try await e.accept(self.signer.sign(manifest(2, issued: t0, expires: t0, [(hybrid, .active)])))
        }
    }

    // MARK: Ratchets

    func testKillIsPermanentEvenAgainstAValidlySignedRevival() async throws {
        let e = try engine()
        _ = try await e.accept(signer.sign(manifest(2, [(hybrid, .active), (classical, .killed)])))
        let outcome = try await e.accept(signer.sign(manifest(3, [(classical, .active), (hybrid, .active)])))
        XCTAssertEqual(outcome, .applied(sequence: 3, ignored: [.killRevoked(classical)]))
        let p = await e.effectivePolicy()
        XCTAssertEqual(p.ranking, [hybrid])
        let tombstones = await e.tombstones
        XCTAssertEqual(tombstones, [classical])
    }

    func testFloorOnlyRises() async throws {
        let e = try engine()
        _ = try await e.accept(signer.sign(manifest(2, floor: .hybridPostQuantum, [(hybrid, .active), (classical, .active)])))
        let outcome = try await e.accept(signer.sign(manifest(3, floor: .classical, [(classical, .active), (hybrid, .active)])))
        XCTAssertEqual(outcome, .applied(sequence: 3, ignored: [.floorLowered(ratchet: .hybridPostQuantum, offered: .classical)]))
        let floor = await e.effectiveFloor
        XCTAssertEqual(floor, .hybridPostQuantum)
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid])
    }

    func testCompiledFloorOverridesAPermissiveManifest() async throws {
        let e = try engine(baseline: manifest(1, [(classical, .active), (hybrid, .active)]), floor: .hybridPostQuantum)
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid])
    }

    func testExpiredBaselineIsTrustedButEvaluatesAsStale() async throws {
        let base = manifest(1, issued: t0.addingTimeInterval(-200), expires: t0.addingTimeInterval(-100), [(hybrid, .active), (classical, .deprecated(sunset: t0.addingTimeInterval(1_000)))])
        let e = try engine(baseline: base)
        let p = await e.effectivePolicy()
        XCTAssertTrue(p.isStale)
        XCTAssertEqual(p.ranking, [hybrid])
    }

    // MARK: Persistence

    func testStateSurvivesRelaunchIncludingRollbackProtectionAndTombstones() async throws {
        let store = InMemoryPolicyStateStore()
        let first = try engine(store: store)
        _ = try await first.accept(signer.sign(manifest(3, [(hybrid, .active), (classical, .killed)])))

        let relaunched = try engine(store: store)
        let sequence = await relaunched.currentManifest.sequence
        XCTAssertEqual(sequence, 3)
        let tombstones = await relaunched.tombstones
        XCTAssertEqual(tombstones, [classical])
        await assertThrowsAsync(.manifestRollback(current: 3, offered: 2)) { try await relaunched.accept(self.signer.sign(manifest(2, [(classical, .active)]))) }
    }

    func testStoredManifestFromAnUnpinnedIdentityIsNotUsedButItsRatchetsStillApply() async throws {
        let rogue = try ManifestSigner()
        let stored = PolicyState(manifest: try rogue.sign(manifest(9, [(classical, .active)])), tombstones: [classical], floor: .hybridPostQuantum, highestSequence: 9)
        let store = InMemoryPolicyStateStore(stored)
        let e = try engine(baseline: manifest(1, [(hybrid, .active), (classical, .active)]), store: store)
        let sequence = await e.currentManifest.sequence
        XCTAssertEqual(sequence, 1, "the unverifiable manifest is not used")
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid], "the stored tombstones and floor still apply, because they can't be used to loosen policy")
        let highest = await e.highestSequence
        XCTAssertEqual(highest, 9)
    }

    /// The scenario the ratchets exist for: a kill and a floor raise are accepted under
    /// anchor A, then a later build pins only anchor B. Nothing may come undone.
    func testRatchetsAndRollbackProtectionSurviveDroppingTheOldAnchor() async throws {
        let store = InMemoryPolicyStateStore()
        let first = try engine(store: store)
        _ = try await first.accept(signer.sign(manifest(5, floor: .hybridPostQuantum, [(hybrid, .active), (classical, .killed)])))

        let next = try ManifestSigner()
        let clock = self.clock!
        let relaunched = try PolicyEngine(
            trustAnchors: [try next.trustAnchor()],
            baseline: try next.sign(manifest(2, [(classical, .active), (hybrid, .active)])),
            compiledFloor: .classical,
            store: store,
            clock: { clock.now }
        )
        let tombstones = await relaunched.tombstones
        XCTAssertEqual(tombstones, [classical])
        let floor = await relaunched.effectiveFloor
        XCTAssertEqual(floor, .hybridPostQuantum)
        let ranking = await relaunched.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid])
        let unverifiedBefore = await relaunched.hasUnverifiedHighWater
        XCTAssertTrue(unverifiedBefore, "the high-water mark 5 comes from state, not from the verified baseline #2")
        let overrideBefore = await relaunched.ratchetsOverrideManifest
        XCTAssertTrue(overrideBefore, "baseline #2 lists classical as active; the genuine stored tombstone kills it, so the flags fire without any tampering")
        await assertThrowsAsync(.manifestRollback(current: 5, offered: 4)) { try await relaunched.accept(next.sign(manifest(4, [(hybrid, .active)]))) }
        let outcome = try await relaunched.accept(next.sign(manifest(6, floor: .hybridPostQuantum, [(hybrid, .active)])))
        XCTAssertEqual(outcome, .applied(sequence: 6, ignored: []))
        let unverifiedAfter = await relaunched.hasUnverifiedHighWater
        XCTAssertFalse(unverifiedAfter)
    }

    func testTamperedTombstonesThatBlockEverythingAreFlaggedButALegitimateKillAllIsNot() async throws {
        let tampered = PolicyState(manifest: try signer.sign(manifest(1, [(hybrid, .active), (classical, .active)])), tombstones: [hybrid, classical], floor: .classical, highestSequence: 1)
        let e = try engine(baseline: manifest(1, [(hybrid, .active), (classical, .active)]), store: InMemoryPolicyStateStore(tampered))
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [])
        let flagged = await e.hasUnusablePolicy
        XCTAssertTrue(flagged)

        let killAll = try engine(baseline: manifest(1, [(hybrid, .killed), (classical, .killed)]))
        let killAllRanking = await killAll.effectivePolicy().ranking
        XCTAssertEqual(killAllRanking, [])
        let killAllFlagged = await killAll.hasUnusablePolicy
        XCTAssertFalse(killAllFlagged, "the manifest itself permits nothing, so the ratchets aren't the cause")

        let healthy = try engine(baseline: manifest(1, [(hybrid, .active)]))
        let healthyFlagged = await healthy.hasUnusablePolicy
        XCTAssertFalse(healthyFlagged)
    }

    /// The ranking and the ratchets must agree on what signed bytes mean, so a manifest
    /// listing one suite twice is refused outright, in either order.
    func testManifestListingASuiteTwiceIsRejectedAsMalformed() async throws {
        let e = try engine()
        // Signed as raw bytes, because `sign(_:)` itself refuses duplicates (next test).
        let first = try signer.sign(payload: ManifestCodec.encode(manifest(2, [(classical, .active), (classical, .killed)])))
        let second = try signer.sign(payload: ManifestCodec.encode(manifest(2, [(classical, .killed), (classical, .active)])))
        await assertThrowsAsync(.manifestMalformed) { try await e.accept(first) }
        await assertThrowsAsync(.manifestMalformed) { try await e.accept(second) }
        let tombstones = await e.tombstones
        XCTAssertEqual(tombstones, [])
    }

    /// Stored ratchets aren't signed. An inflated high-water mark can't loosen
    /// policy, but it does freeze updates; the engine must make that detectable.
    func testInflatedStoredHighWaterFreezesUpdatesDetectably() async throws {
        let stored = PolicyState(manifest: try signer.sign(m1), tombstones: [], floor: .classical, highestSequence: .max)
        let e = try engine(store: InMemoryPolicyStateStore(stored))
        let flagged = await e.hasUnverifiedHighWater
        XCTAssertTrue(flagged)
        await assertThrowsAsync(.manifestRollback(current: .max, offered: 2)) { try await e.accept(self.signer.sign(manifest(2, [(hybrid, .active)]))) }
        let current = await e.currentManifest.sequence
        XCTAssertEqual(current, 1, "the error's `current` exceeds the verified manifest, which is how an app tells a freeze from a real rollback")

        let healthy = try engine()
        let notFlagged = await healthy.hasUnverifiedHighWater
        XCTAssertFalse(notFlagged)
    }

    /// Forward compatibility, status half: a status a future server introduces must
    /// not freeze old clients. The floor stays classical, so only the unknown status
    /// can be what removes classical from the ranking; it must not tombstone it.
    func testUnknownStatusFromAFutureServerMakesTheSuiteUnusableButNotKilled() async throws {
        let e = try engine(baseline: manifest(1, [(hybrid, .active), (classical, .active)]))
        let json = """
        {"entries":[{"status":{"active":{}},"suite":"\(hybrid.rawValue)"},{"status":{"paused":{"until":"2027-01-01T00:00:00Z"}},"suite":"\(classical.rawValue)"}],
         "expiresAt":"2027-01-16T08:00:00Z","issuedAt":"2027-01-15T07:59:00Z","minimumClass":"classical","sequence":2}
        """
        let outcome = try await e.accept(signer.sign(payload: Data(json.utf8)))
        XCTAssertEqual(outcome, .applied(sequence: 2, ignored: []))
        let floor = await e.effectiveFloor
        XCTAssertEqual(floor, .classical, "the floor must not be what removes classical in this test")
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid])
        let tombstones = await e.tombstones
        XCTAssertEqual(tombstones, [], "an unknown status is not a kill")
    }

    /// Forward compatibility, class half: with only known statuses, an unknown
    /// `minimumClass` reads as the strictest known class, and because the floor is a
    /// ratchet that survives a relaunch (documented as permanent in the README).
    func testUnknownClassFromAFutureServerRaisesTheFloorToTheStrictestKnownClass() async throws {
        let store = InMemoryPolicyStateStore()
        let e = try engine(baseline: manifest(1, [(hybrid, .active), (classical, .active)]), store: store)
        let json = """
        {"entries":[{"status":{"active":{}},"suite":"\(hybrid.rawValue)"},{"status":{"active":{}},"suite":"\(classical.rawValue)"}],
         "expiresAt":"2027-01-16T08:00:00Z","issuedAt":"2027-01-15T07:59:00Z","minimumClass":"pq-only","sequence":2}
        """
        let outcome = try await e.accept(signer.sign(payload: Data(json.utf8)))
        XCTAssertEqual(outcome, .applied(sequence: 2, ignored: []))
        let floor = await e.effectiveFloor
        XCTAssertEqual(floor, .hybridPostQuantum)
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid])

        let relaunched = try engine(baseline: manifest(1, [(hybrid, .active), (classical, .active)]), store: store)
        let floorAfterRelaunch = await relaunched.effectiveFloor
        XCTAssertEqual(floorAfterRelaunch, .hybridPostQuantum, "the raised floor is a ratchet")
    }

    func testStatusWireFormatMatchesEarlierReleasesExactly() throws {
        let sunset = Date(timeIntervalSince1970: 1_800_000_000)
        let cases: [(SuiteStatus, String)] = [
            (.active, #"{"active":{}}"#),
            (.killed, #"{"killed":{}}"#),
            (.deprecated(sunset: sunset), #"{"deprecated":{"sunset":"2027-01-15T08:00:00Z"}}"#),
        ]
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        for (status, wire) in cases {
            XCTAssertEqual(String(decoding: try encoder.encode(status), as: UTF8.self), wire)
            XCTAssertEqual(try decoder.decode(SuiteStatus.self, from: Data(wire.utf8)), status)
        }
    }

    func testSignerRefusesToMintAManifestThatListsASuiteTwice() {
        XCTAssertThrows(.manifestMalformed, try signer.sign(manifest(2, [(hybrid, .active), (hybrid, .killed)])))
    }

    /// The silent downgrade: tombstoning only the hybrid suite while the manifest still
    /// permits classical moves every new seal to classical. Nothing is empty, so only
    /// `ratchetsOverrideManifest` can see it.
    func testTombstoningOnlyTheStrongestSuiteIsFlaggedAsAnOverride() async throws {
        let m2 = manifest(1, [(hybrid, .active), (classical, .deprecated(sunset: t0.addingTimeInterval(1_000)))])
        let tampered = PolicyState(manifest: try signer.sign(m2), tombstones: [hybrid], floor: .classical, highestSequence: 1)
        let e = try engine(baseline: m2, store: InMemoryPolicyStateStore(tampered))
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [classical])
        let unusable = await e.hasUnusablePolicy
        XCTAssertFalse(unusable, "something is still usable, which is what makes this downgrade silent")
        let override = await e.ratchetsOverrideManifest
        XCTAssertTrue(override)

        let healthy = try engine(baseline: m2)
        let healthyOverride = await healthy.ratchetsOverrideManifest
        XCTAssertFalse(healthyOverride)
    }

    /// Tombstoning a weaker suite, or inflating the stored floor, leaves the preferred
    /// suite alone but silently drops interop with classical-only peers.
    func testTombstoneOrFloorOnAWeakerSuiteIsAlsoFlaggedAsAnOverride() async throws {
        let m2 = manifest(1, [(hybrid, .active), (classical, .deprecated(sunset: t0.addingTimeInterval(1_000)))])
        for tampered in [
            PolicyState(manifest: try signer.sign(m2), tombstones: [classical], floor: .classical, highestSequence: 1),
            PolicyState(manifest: try signer.sign(m2), tombstones: [], floor: .hybridPostQuantum, highestSequence: 1),
        ] {
            let e = try engine(baseline: m2, store: InMemoryPolicyStateStore(tampered))
            let ranking = await e.effectivePolicy().ranking
            XCTAssertEqual(ranking, [hybrid])
            let unusable = await e.hasUnusablePolicy
            XCTAssertFalse(unusable)
            let override = await e.ratchetsOverrideManifest
            XCTAssertTrue(override, "the preferred suite is unchanged, so only a whole-ranking comparison sees this")
        }
    }

    func testRevivalWhileSomethingIsStillUsableIsReportedAsAnOverrideButNotAsUnusable() async throws {
        let e = try engine(baseline: manifest(1, [(hybrid, .active), (classical, .active)]))
        _ = try await e.accept(signer.sign(manifest(2, [(hybrid, .active), (classical, .killed)])))
        _ = try await e.accept(signer.sign(manifest(3, [(classical, .active), (hybrid, .active)])))
        let ranking = await e.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid])
        let unusable = await e.hasUnusablePolicy
        XCTAssertFalse(unusable)
        let override = await e.ratchetsOverrideManifest
        XCTAssertTrue(override)
    }

    func testRevivalOfAKilledSuiteIsReportedAsAnOverride() async throws {
        let e = try engine(baseline: manifest(1, [(hybrid, .active), (classical, .active)]))
        _ = try await e.accept(signer.sign(manifest(2, [(classical, .killed), (hybrid, .killed)])))
        _ = try await e.accept(signer.sign(manifest(3, [(classical, .active)])))
        let unusable = await e.hasUnusablePolicy
        let override = await e.ratchetsOverrideManifest
        XCTAssertTrue(unusable)
        XCTAssertTrue(override)
    }

    func testAStoreThatFailsToLoadFailsInitialisationInsteadOfBeingOverwritten() throws {
        final class UnreadableStore: PolicyStateStore {
            let saves = Mutex(0)
            func load() throws -> PolicyState? { throw CocoaError(.fileReadUnknown) }
            func save(_ state: PolicyState) throws { saves.withLock { $0 += 1 } }
        }
        let store = UnreadableStore()
        XCTAssertThrowsError(try engine(store: store))
        XCTAssertEqual(store.saves.withLock { $0 }, 0)
    }

    func testStateWrittenBeforeHighestSequenceExistedStillDecodes() throws {
        let signed = try signer.sign(m1)
        let legacy: [String: Any] = [
            "manifest": [
                "payload": signed.payload.base64EncodedString(),
                "classicalSignature": signed.classicalSignature.base64EncodedString(),
                "postQuantumSignature": signed.postQuantumSignature.base64EncodedString(),
            ],
            "tombstones": [classical.rawValue],
            "floor": "classical",
        ]
        let data = try JSONSerialization.data(withJSONObject: legacy)
        let decoded = try JSONDecoder().decode(PolicyState.self, from: data)
        XCTAssertEqual(decoded.highestSequence, 0)
        XCTAssertEqual(decoded.tombstones, [classical])
    }

    func testNewerCompiledBaselineWinsButStoredRatchetsSurvive() async throws {
        let store = InMemoryPolicyStateStore()
        let first = try engine(store: store)
        _ = try await first.accept(signer.sign(manifest(2, floor: .hybridPostQuantum, [(hybrid, .active), (classical, .killed)])))

        let upgraded = try engine(baseline: manifest(5, [(classical, .active), (hybrid, .active)]), store: store)
        let sequence = await upgraded.currentManifest.sequence
        XCTAssertEqual(sequence, 5)
        let ranking = await upgraded.effectivePolicy().ranking
        XCTAssertEqual(ranking, [hybrid], "tombstone and floor from the stored state still apply")
    }

    func testFailedSaveLeavesTheCurrentManifestUnchanged() async throws {
        let store = FailingPolicyStore()
        let e = try engine(store: store)
        store.setFailing(true)
        do {
            _ = try await e.accept(signer.sign(manifest(2, [(hybrid, .active)])))
            XCTFail("expected the save failure to propagate")
        } catch {}
        let sequence = await e.currentManifest.sequence
        XCTAssertEqual(sequence, 1)
        XCTAssertEqual(try store.load()?.manifest.payload, try signer.sign(m1).payload)
    }

    /// Twenty manifests accepted from twenty concurrent tasks in shuffled order. Some
    /// are applied, the rest are rejected as rollbacks, and whatever the interleaving,
    /// memory and the store both end on the highest sequence.
    func testConcurrentAcceptsNeverPersistAnOlderManifestOverANewerOne() async throws {
        let store = InMemoryPolicyStateStore()
        let e = try engine(store: store)
        let signed = try (2...21).map { try signer.sign(manifest(UInt64($0), [(hybrid, .active)])) }.shuffled()
        let applied = await withTaskGroup(of: Bool.self) { group in
            for manifest in signed {
                group.addTask {
                    do {
                        if case .applied = try await e.accept(manifest) { return true }
                        return false
                    } catch {
                        return false
                    }
                }
            }
            var count = 0
            for await ok in group where ok { count += 1 }
            return count
        }
        XCTAssertGreaterThanOrEqual(applied, 1)
        let sequence = await e.currentManifest.sequence
        XCTAssertEqual(sequence, 21)
        let persisted = try XCTUnwrap(try store.load())
        XCTAssertEqual(try ManifestCodec.decode(persisted.manifest.payload).sequence, 21)
    }

    func testLoweredStoredFloorHealsToTheCurrentManifestsFloor() async throws {
        let raised = try signer.sign(manifest(2, floor: .hybridPostQuantum, [(hybrid, .active)]))
        let tampered = InMemoryPolicyStateStore(PolicyState(manifest: raised, tombstones: [], floor: .classical, highestSequence: 2))
        let e = try engine(store: tampered)
        let floor = await e.effectiveFloor
        XCTAssertEqual(floor, .hybridPostQuantum)
    }

    /// Pins a documented, undetectable limit: deleting the ratchets while keeping a
    /// current manifest whose loosenings were ignored lets those loosenings apply.
    func testDeletingRatchetsLetsAnIgnoredRevivalTakeEffectUndetected() async throws {
        let store = InMemoryPolicyStateStore()
        let e = try engine(store: store)
        _ = try await e.accept(signer.sign(manifest(2, floor: .hybridPostQuantum, [(hybrid, .active), (classical, .killed)])))
        let revival = try signer.sign(manifest(3, [(hybrid, .active), (classical, .active)]))
        _ = try await e.accept(revival)
        let before = await e.effectivePolicy().ranking
        XCTAssertEqual(before, [hybrid], "while the ratchets are intact the revival is ignored")

        try store.save(PolicyState(manifest: revival, tombstones: [], floor: .classical, highestSequence: 3))
        let relaunched = try engine(store: store)
        let after = await relaunched.effectivePolicy().ranking
        XCTAssertEqual(Set(after), [hybrid, classical])
        let flags = await [relaunched.ratchetsOverrideManifest, relaunched.hasUnusablePolicy, relaunched.hasUnverifiedHighWater]
        XCTAssertEqual(flags, [false, false, false], "no flag can see deleted ratchets (README Limits)")
    }
}
