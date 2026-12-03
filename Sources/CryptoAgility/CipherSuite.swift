import CryptoKit
import Foundation

/// Private key material for one suite.
///
/// The library never persists keys. In an app, store `keyMaterial` in the Keychain
/// (ideally wrapped by a Secure Enclave key). `description` is redacted so the key
/// can't leak through logging or string interpolation.
public struct SuitePrivateKey: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let suite: SuiteID
    public let keyMaterial: Data

    public init(suite: SuiteID, keyMaterial: Data) {
        self.suite = suite
        self.keyMaterial = keyMaterial
    }

    public var description: String { "SuitePrivateKey(\(suite), <redacted>)" }
    public var debugDescription: String { description }
}

public struct SuiteKeyPair: Sendable {
    public let publicKey: Data
    public let privateKey: SuitePrivateKey

    public init(publicKey: Data, privateKey: SuitePrivateKey) {
        self.publicKey = publicKey
        self.privateKey = privateKey
    }
}

/// Output of a single-shot seal: the KEM encapsulation plus the AEAD ciphertext.
public struct SealedPayload: Codable, Sendable, Equatable {
    public let encapsulatedKey: Data
    public let ciphertext: Data

    public init(encapsulatedKey: Data, ciphertext: Data) {
        self.encapsulatedKey = encapsulatedKey
        self.ciphertext = ciphertext
    }
}

/// One versioned way to encrypt to a public key.
///
/// The protocol is deliberately small: key generation plus single-shot seal/open
/// with caller-supplied `info` (bound into the key schedule) and `aad`. Everything
/// about *which* suite to use lives above it, in ``EffectivePolicy``, so adding or
/// killing a suite never touches call sites.
public protocol CipherSuite: Sendable {
    var id: SuiteID { get }
    var securityClass: SecurityClass { get }

    func generateKeyPair() throws -> SuiteKeyPair
    func seal(_ plaintext: Data, to publicKey: Data, info: Data, authenticating aad: Data) throws -> SealedPayload
    func open(_ payload: SealedPayload, with privateKey: SuitePrivateKey, info: Data, authenticating aad: Data) throws -> Data
}

/// HPKE (RFC 9180) base mode with X-Wing: ML-KEM-768 combined with X25519, then
/// HKDF-SHA256 and AES-256-GCM. CryptoKit implements the KEM and the combiner;
/// this type only adapts it to ``CipherSuite``.
public struct XWingHybridSuite: CipherSuite {
    public static let id: SuiteID = "hybrid.xwing-mlkem768-x25519.hkdf-sha256.aes256gcm"

    public init() {}

    public var id: SuiteID { Self.id }
    public var securityClass: SecurityClass { .hybridPostQuantum }

    public func generateKeyPair() throws -> SuiteKeyPair {
        do {
            let key = try XWingMLKEM768X25519.PrivateKey.generate()
            return SuiteKeyPair(
                publicKey: key.publicKey.rawRepresentation,
                privateKey: SuitePrivateKey(suite: id, keyMaterial: key.integrityCheckedRepresentation)
            )
        } catch {
            throw CryptoAgilityError.invalidKeyMaterial(id)
        }
    }

    public func seal(_ plaintext: Data, to publicKey: Data, info: Data, authenticating aad: Data) throws -> SealedPayload {
        let recipient: XWingMLKEM768X25519.PublicKey
        do {
            recipient = try XWingMLKEM768X25519.PublicKey(rawRepresentation: publicKey)
        } catch {
            throw CryptoAgilityError.invalidKeyMaterial(id)
        }
        do {
            var sender = try HPKE.Sender(
                recipientKey: recipient,
                ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                info: info
            )
            let ciphertext = try sender.seal(plaintext, authenticating: aad)
            return SealedPayload(encapsulatedKey: sender.encapsulatedKey, ciphertext: ciphertext)
        } catch {
            throw CryptoAgilityError.encryptionFailed(id)
        }
    }

    public func open(_ payload: SealedPayload, with privateKey: SuitePrivateKey, info: Data, authenticating aad: Data) throws -> Data {
        guard privateKey.suite == id else {
            throw CryptoAgilityError.keySuiteMismatch(expected: id, actual: privateKey.suite)
        }
        let key: XWingMLKEM768X25519.PrivateKey
        do {
            key = try XWingMLKEM768X25519.PrivateKey(integrityCheckedRepresentation: privateKey.keyMaterial)
        } catch {
            throw CryptoAgilityError.invalidKeyMaterial(id)
        }
        do {
            var recipient = try HPKE.Recipient(
                privateKey: key,
                ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                info: info,
                encapsulatedKey: payload.encapsulatedKey
            )
            return try recipient.open(payload.ciphertext, authenticating: aad)
        } catch {
            throw CryptoAgilityError.decryptionFailed(id)
        }
    }
}

/// HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256) and ChaCha20-Poly1305.
/// Classical only: kept so the library can interoperate with pre-PQ peers and data,
/// and so the demo can show it being killed.
public struct X25519ClassicalSuite: CipherSuite {
    public static let id: SuiteID = "classical.x25519.hkdf-sha256.chacha20poly1305"

    public init() {}

    public var id: SuiteID { Self.id }
    public var securityClass: SecurityClass { .classical }

    public func generateKeyPair() throws -> SuiteKeyPair {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return SuiteKeyPair(
            publicKey: key.publicKey.rawRepresentation,
            privateKey: SuitePrivateKey(suite: id, keyMaterial: key.rawRepresentation)
        )
    }

    public func seal(_ plaintext: Data, to publicKey: Data, info: Data, authenticating aad: Data) throws -> SealedPayload {
        let recipient: Curve25519.KeyAgreement.PublicKey
        do {
            recipient = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey)
        } catch {
            throw CryptoAgilityError.invalidKeyMaterial(id)
        }
        do {
            var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: .Curve25519_SHA256_ChachaPoly, info: info)
            let ciphertext = try sender.seal(plaintext, authenticating: aad)
            return SealedPayload(encapsulatedKey: sender.encapsulatedKey, ciphertext: ciphertext)
        } catch {
            throw CryptoAgilityError.encryptionFailed(id)
        }
    }

    public func open(_ payload: SealedPayload, with privateKey: SuitePrivateKey, info: Data, authenticating aad: Data) throws -> Data {
        guard privateKey.suite == id else {
            throw CryptoAgilityError.keySuiteMismatch(expected: id, actual: privateKey.suite)
        }
        let key: Curve25519.KeyAgreement.PrivateKey
        do {
            key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey.keyMaterial)
        } catch {
            throw CryptoAgilityError.invalidKeyMaterial(id)
        }
        do {
            var recipient = try HPKE.Recipient(
                privateKey: key,
                ciphersuite: .Curve25519_SHA256_ChachaPoly,
                info: info,
                encapsulatedKey: payload.encapsulatedKey
            )
            return try recipient.open(payload.ciphertext, authenticating: aad)
        } catch {
            throw CryptoAgilityError.decryptionFailed(id)
        }
    }
}

/// The suites this build of the app can execute. A suite the registry doesn't know
/// is never negotiated, whatever a manifest says.
public struct SuiteRegistry: Sendable {
    private let suites: [SuiteID: any CipherSuite]

    /// If two suites share an id, the first one wins; ids are meant to be unique.
    /// Ids starting with `reserved.` (see ``SuiteID/recordContent``) are skipped, so
    /// a reserved id can never be registered and therefore never negotiated.
    public init(_ suites: [any CipherSuite]) {
        var table: [SuiteID: any CipherSuite] = [:]
        for suite in suites where table[suite.id] == nil && !suite.id.isReserved {
            table[suite.id] = suite
        }
        self.suites = table
    }

    /// X-Wing hybrid plus classical X25519.
    public static let standard = SuiteRegistry([XWingHybridSuite(), X25519ClassicalSuite()])

    public var ids: Set<SuiteID> { Set(suites.keys) }

    public func suite(_ id: SuiteID) -> (any CipherSuite)? { suites[id] }

    public func require(_ id: SuiteID) throws -> any CipherSuite {
        guard let suite = suites[id] else { throw CryptoAgilityError.unknownSuite(id) }
        return suite
    }
}
