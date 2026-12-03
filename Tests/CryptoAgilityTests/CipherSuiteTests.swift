import Foundation
import XCTest
@testable import CryptoAgility

final class CipherSuiteTests: XCTestCase {
    private let suites: [any CipherSuite] = [XWingHybridSuite(), X25519ClassicalSuite()]

    func testEachSuiteRoundTripsPlaintextWithMatchingInfoAndAAD() throws {
        for suite in suites {
            let pair = try suite.generateKeyPair()
            let sealed = try suite.seal(Data("hello".utf8), to: pair.publicKey, info: Data("i".utf8), authenticating: Data("a".utf8))
            let opened = try suite.open(sealed, with: pair.privateKey, info: Data("i".utf8), authenticating: Data("a".utf8))
            XCTAssertEqual(opened, Data("hello".utf8), "\(suite.id)")
        }
    }

    func testOpenFailsWhenInfoDiffers() throws {
        for suite in suites {
            let pair = try suite.generateKeyPair()
            let sealed = try suite.seal(Data("m".utf8), to: pair.publicKey, info: Data("one".utf8), authenticating: Data())
            XCTAssertThrows(.decryptionFailed(suite.id), try suite.open(sealed, with: pair.privateKey, info: Data("two".utf8), authenticating: Data()))
        }
    }

    func testOpenFailsWhenAADDiffers() throws {
        for suite in suites {
            let pair = try suite.generateKeyPair()
            let sealed = try suite.seal(Data("m".utf8), to: pair.publicKey, info: Data(), authenticating: Data("one".utf8))
            XCTAssertThrows(.decryptionFailed(suite.id), try suite.open(sealed, with: pair.privateKey, info: Data(), authenticating: Data("two".utf8)))
        }
    }

    func testOpenFailsWithAnotherRecipientsKey() throws {
        for suite in suites {
            let alice = try suite.generateKeyPair()
            let mallory = try suite.generateKeyPair()
            let sealed = try suite.seal(Data("m".utf8), to: alice.publicKey, info: Data(), authenticating: Data())
            XCTAssertThrows(.decryptionFailed(suite.id), try suite.open(sealed, with: mallory.privateKey, info: Data(), authenticating: Data()))
        }
    }

    func testOpenRejectsAPrivateKeyMintedForAnotherSuite() throws {
        let hybridSuite = XWingHybridSuite()
        let classicalKey = try X25519ClassicalSuite().generateKeyPair().privateKey
        let pair = try hybridSuite.generateKeyPair()
        let sealed = try hybridSuite.seal(Data("m".utf8), to: pair.publicKey, info: Data(), authenticating: Data())
        XCTAssertThrows(
            .keySuiteMismatch(expected: hybrid, actual: classical),
            try hybridSuite.open(sealed, with: classicalKey, info: Data(), authenticating: Data())
        )
    }

    func testSealRejectsAPublicKeyOfTheWrongShape() {
        for suite in suites {
            XCTAssertThrows(.invalidKeyMaterial(suite.id), try suite.seal(Data("m".utf8), to: Data([1, 2, 3]), info: Data(), authenticating: Data()))
        }
    }

    /// Proves the hybrid suite really runs X-Wing: its public key is an ML-KEM-768 key
    /// (1184 bytes) plus an X25519 key (32), and its encapsulation is an ML-KEM-768
    /// ciphertext (1088) plus an X25519 share (32). A classical suite mislabelled as
    /// hybrid would produce 32 and 32.
    func testHybridSuiteCarriesMLKEM768SizedKeysAndEncapsulations() throws {
        let suite = XWingHybridSuite()
        let pair = try suite.generateKeyPair()
        let sealed = try suite.seal(Data("m".utf8), to: pair.publicKey, info: Data(), authenticating: Data())
        XCTAssertEqual(pair.publicKey.count, 1216)
        XCTAssertEqual(sealed.encapsulatedKey.count, 1120)

        let classicalPair = try X25519ClassicalSuite().generateKeyPair()
        let classicalSealed = try X25519ClassicalSuite().seal(Data("m".utf8), to: classicalPair.publicKey, info: Data(), authenticating: Data())
        XCTAssertEqual(classicalPair.publicKey.count, 32)
        XCTAssertEqual(classicalSealed.encapsulatedKey.count, 32)
    }

    func testPrivateKeyDescriptionsNeverContainKeyMaterial() throws {
        let key = try XWingHybridSuite().generateKeyPair().privateKey
        for text in [key.description, key.debugDescription, "\(key)", String(reflecting: key)] {
            XCTAssertFalse(text.contains(key.keyMaterial.base64EncodedString()))
            XCTAssertTrue(text.contains("redacted"))
        }
    }

    func testRegistryKeepsTheFirstSuiteRegisteredUnderAnId() throws {
        let registry = SuiteRegistry([GarbageSealingSuite(), XWingHybridSuite()])
        let suite = try registry.require(hybrid)
        XCTAssertTrue(suite is GarbageSealingSuite)
        XCTAssertThrows(.unknownSuite(classical), try registry.require(classical))
    }

    func testRegistryRefusesReservedIdsSoTheyCanNeverBeNegotiated() {
        struct Impostor: CipherSuite {
            let id: SuiteID
            var securityClass: SecurityClass { .hybridPostQuantum }
            func generateKeyPair() throws -> SuiteKeyPair { try XWingHybridSuite().generateKeyPair() }
            func seal(_ plaintext: Data, to publicKey: Data, info: Data, authenticating aad: Data) throws -> SealedPayload {
                try XWingHybridSuite().seal(plaintext, to: publicKey, info: info, authenticating: aad)
            }
            func open(_ payload: SealedPayload, with privateKey: SuitePrivateKey, info: Data, authenticating aad: Data) throws -> Data {
                try XWingHybridSuite().open(payload, with: privateKey, info: info, authenticating: aad)
            }
        }
        let registry = SuiteRegistry([Impostor(id: .recordContent), Impostor(id: .manifestSigningKey), Impostor(id: "reserved.anything")])
        XCTAssertTrue(registry.ids.isEmpty)
        XCTAssertTrue(SuiteID.recordContent.isReserved)
        XCTAssertTrue(SuiteID.manifestSigningKey.isReserved)
        XCTAssertFalse(hybrid.isReserved)
    }

    func testTranscriptLengthPrefixesKeepDifferentFieldSplitsDistinct() throws {
        let a = try Envelope.info(suite: "x", sequence: 1, supported: ["ab", "c"], bundleDigest: Data())
        let b = try Envelope.info(suite: "x", sequence: 1, supported: ["a", "bc"], bundleDigest: Data())
        let c = try Envelope.info(suite: "x", sequence: 1, supported: ["abc"], bundleDigest: Data())
        XCTAssertNotEqual(a, b)
        XCTAssertNotEqual(a, c)
        XCTAssertNotEqual(b, c)
    }
}
