import Foundation
import XCTest
@testable import CryptoAgility

final class EnvelopeTests: XCTestCase {
    private var server: Keyring!
    private let both = policy([hybrid, classical], sequence: 2)

    override func setUpWithError() throws {
        server = try Keyring(ownerID: "server", suites: [hybrid, classical])
    }

    private func seal(_ policy: EffectivePolicy, bundle: KeyBundle? = nil, aad: Data = Data()) throws -> Envelope {
        try EnvelopeSealer().seal(Data("secret".utf8), to: bundle ?? server.bundle, policy: policy, associatedData: aad)
    }

    private func reencode(_ e: Envelope, suite: SuiteID? = nil, sequence: UInt64? = nil, supported: [SuiteID]? = nil, digest: Data? = nil) -> Envelope {
        Envelope(
            suite: suite ?? e.suite,
            senderManifestSequence: sequence ?? e.senderManifestSequence,
            senderSupported: supported ?? e.senderSupported,
            recipientBundleDigest: digest ?? e.recipientBundleDigest,
            payload: e.payload
        )
    }

    // MARK: Negotiation

    func testNegotiationPicksTheHighestRankedSuiteTheBundleSupports() throws {
        XCTAssertEqual(try EnvelopeSealer().negotiate(bundle: server.bundle, policy: both), hybrid)
        let classicalOnly = try Keyring(ownerID: "old", suites: [classical])
        XCTAssertEqual(try EnvelopeSealer().negotiate(bundle: classicalOnly.bundle, policy: both), classical)
    }

    func testNegotiationRefusesWhenNothingPermittedIsOnOffer() throws {
        let classicalOnly = try Keyring(ownerID: "old", suites: [classical])
        XCTAssertThrows(.noAcceptableSuite, try EnvelopeSealer().negotiate(bundle: classicalOnly.bundle, policy: policy([hybrid])))
    }

    func testNegotiationSkipsSuitesTheSenderCannotExecute() throws {
        let legacySealer = EnvelopeSealer(registry: SuiteRegistry([X25519ClassicalSuite()]))
        XCTAssertEqual(try legacySealer.negotiate(bundle: server.bundle, policy: both), classical)
    }

    func testExplicitSuiteMustBePermittedBySendersPolicy() {
        XCTAssertThrows(.suiteNotPermitted(classical), try EnvelopeSealer().seal(Data(), to: server.bundle, suite: classical, policy: policy([hybrid])))
    }

    // MARK: Happy path

    func testSealedEnvelopeOpensWithTheNegotiatedSuiteAndNoAdvisory() throws {
        let opened = try EnvelopeOpener().open(try seal(both), with: server, policy: both)
        XCTAssertEqual(opened.plaintext, Data("secret".utf8))
        XCTAssertEqual(opened.suite, hybrid)
        XCTAssertNil(opened.advisory)
    }

    func testEnvelopeSurvivesAJSONWireRoundTrip() throws {
        let wire = try JSONEncoder().encode(try seal(both))
        let decoded = try JSONDecoder().decode(Envelope.self, from: wire)
        XCTAssertEqual(try EnvelopeOpener().open(decoded, with: server, policy: both).plaintext, Data("secret".utf8))
    }

    func testAssociatedDataMustMatch() throws {
        let e = try seal(both, aad: Data("conversation-1".utf8))
        XCTAssertThrows(.decryptionFailed(hybrid), try EnvelopeOpener().open(e, with: server, policy: both, associatedData: Data("conversation-2".utf8)))
    }

    // MARK: Downgrade resistance

    func testStrippingTheHybridKeyFromTheBundleInTransitIsDetected() throws {
        let stripped = KeyBundle(ownerID: "server", keys: server.bundle.keys.filter { $0.suite != hybrid })
        let e = try seal(both, bundle: stripped)
        XCTAssertEqual(e.suite, classical, "the sender was fooled into classical")
        XCTAssertThrows(.bundleMismatch, try EnvelopeOpener().open(e, with: server, policy: both))
    }

    func testStrippingAndForgingTheDigestFieldStillFailsBecauseTheDigestIsInTheKeySchedule() throws {
        let stripped = KeyBundle(ownerID: "server", keys: server.bundle.keys.filter { $0.suite != hybrid })
        let forged = reencode(try seal(both, bundle: stripped), digest: server.bundleDigest)
        XCTAssertThrows(.decryptionFailed(classical), try EnvelopeOpener().open(forged, with: server, policy: both))
    }

    func testEditingTheSendersSupportedListInTransitFailsDecryption() throws {
        // The attacker makes a classical envelope look like it came from a classical-only sender.
        let downgraded = try EnvelopeSealer().seal(Data("secret".utf8), to: server.bundle, suite: classical, policy: both)
        let edited = reencode(downgraded, supported: [classical])
        XCTAssertThrows(.decryptionFailed(classical), try EnvelopeOpener().open(edited, with: server, policy: both))
    }

    func testEditingTheManifestSequenceInTransitFailsDecryption() throws {
        let edited = reencode(try seal(both), sequence: 1)
        XCTAssertThrows(.decryptionFailed(hybrid), try EnvelopeOpener().open(edited, with: server, policy: both))
    }

    func testRelabellingTheSuiteFailsDecryption() throws {
        let classicalEnvelope = try EnvelopeSealer().seal(Data("secret".utf8), to: server.bundle, policy: policy([classical, hybrid], sequence: 2))
        let relabelled = reencode(classicalEnvelope, suite: hybrid)
        XCTAssertThrows(.decryptionFailed(hybrid), try EnvelopeOpener().open(relabelled, with: server, policy: both))
    }

    func testSenderChoosingAWeakerSuiteUnderTheSameManifestIsRejected() throws {
        let e = try EnvelopeSealer().seal(Data("secret".utf8), to: server.bundle, suite: classical, policy: both)
        XCTAssertThrows(.downgradeDetected(chosen: classical, expected: hybrid), try EnvelopeOpener().open(e, with: server, policy: both))
    }

    /// The deliberately broken sender for the transcript-binding claim: it seals with
    /// an `info` that leaves out the bundle digest. The recipient must refuse it.
    func testASenderThatOmitsTheBundleDigestFromTheTranscriptIsRejected() throws {
        let info = try Envelope.info(suite: hybrid, sequence: 2, supported: both.ranking, bundleDigest: Data())
        let publicKey = try XCTUnwrap(server.bundle.publicKey(for: hybrid))
        let payload = try XWingHybridSuite().seal(Data("secret".utf8), to: publicKey, info: info, authenticating: Data())
        let broken = Envelope(suite: hybrid, senderManifestSequence: 2, senderSupported: both.ranking, recipientBundleDigest: server.bundleDigest, payload: payload)
        XCTAssertThrows(.decryptionFailed(hybrid), try EnvelopeOpener().open(broken, with: server, policy: both))
    }

    // MARK: Mixed versions

    func testSenderOnAnOlderManifestIsAcceptedWithAnAdvisoryWhenItsSuiteIsStillPermitted() throws {
        let olderSender = policy([classical], sequence: 1)
        let opened = try EnvelopeOpener().open(try seal(olderSender), with: server, policy: both)
        XCTAssertEqual(opened.suite, classical)
        XCTAssertEqual(opened.advisory, .manifestMismatch(sender: 1, recipient: 2))
    }

    /// Pins the documented limit: HPKE base mode doesn't authenticate the sender, so a
    /// fresh classical-only envelope claiming the recipient's own manifest is accepted
    /// with no advisory while the recipient's policy still permits classical. Killing
    /// classical is what closes it.
    func testFreshClassicalOnlyEnvelopeClaimingTheRecipientsManifestIsAcceptedWithoutAdvisory() throws {
        let impostor = policy([classical], sequence: both.manifestSequence)
        let opened = try EnvelopeOpener().open(try seal(impostor), with: server, policy: both)
        XCTAssertEqual(opened.suite, classical)
        XCTAssertNil(opened.advisory)
        XCTAssertThrows(.suiteNotPermitted(classical), try EnvelopeOpener().open(try seal(policy([classical], sequence: 3)), with: server, policy: policy([hybrid], sequence: 3)))
    }

    func testRecipientRejectsASuiteItsPolicyKilledEvenIfTheCryptoIsValid() throws {
        let staleSender = policy([classical], sequence: 2)
        let recipientAfterKill = policy([hybrid], sequence: 3)
        XCTAssertThrows(.suiteNotPermitted(classical), try EnvelopeOpener().open(try seal(staleSender), with: server, policy: recipientAfterKill))
    }

    func testEnvelopeWhoseSuiteIsMissingFromItsOwnSupportedListIsMalformed() throws {
        let e = reencode(try seal(both), supported: [classical])
        XCTAssertThrows(.envelopeMalformed, try EnvelopeOpener().open(e, with: server, policy: both))
    }

    func testRecipientWithoutAKeyForTheSuiteSaysSo() throws {
        let hybridOnly = try Keyring(ownerID: "server", suites: [hybrid])
        let e = try EnvelopeSealer().seal(Data(), to: server.bundle, policy: policy([classical], sequence: 2))
        let retargeted = reencode(e, digest: hybridOnly.bundleDigest)
        XCTAssertThrows(.missingPrivateKey(classical), try EnvelopeOpener().open(retargeted, with: hybridOnly, policy: policy([classical], sequence: 2)))
    }

    // MARK: Bundle digest

    func testBundleDigestIgnoresKeyOrderButChangesWhenAKeyIsReplacedOrRemoved() throws {
        let keys = server.bundle.keys
        let reordered = KeyBundle(ownerID: "server", keys: keys.reversed())
        XCTAssertEqual(try reordered.digest(), server.bundleDigest)

        let other = try Keyring(ownerID: "server", suites: [hybrid, classical])
        let replaced = KeyBundle(ownerID: "server", keys: keys.filter { $0.suite != classical } + other.bundle.keys.filter { $0.suite == classical })
        XCTAssertNotEqual(try replaced.digest(), server.bundleDigest)
        XCTAssertNotEqual(try KeyBundle(ownerID: "server", keys: keys.filter { $0.suite != hybrid }).digest(), server.bundleDigest)
        XCTAssertNotEqual(try KeyBundle(ownerID: "someone-else", keys: keys).digest(), server.bundleDigest)
    }

    func testKeyringRejectsSuitesTheRegistryDoesNotKnow() {
        XCTAssertThrows(.unknownSuite("future.suite"), try Keyring(ownerID: "x", suites: ["future.suite"]))
    }
}
