import CryptoKit
import Foundation

/// Server-side status of one suite.
///
/// Forward-compatible decoding: a status this build doesn't know (one a future
/// server introduces) decodes as `deprecated(sunset: .distantPast)`, so the suite is
/// unusable on this device but *not* tombstoned. The manifest is still accepted, so
/// its kills and floor still apply instead of the device freezing on old policy.
public enum SuiteStatus: Codable, Sendable, Equatable {
    /// May be negotiated and used for new data.
    case active
    /// Still negotiable, always ranked below every active suite, and unusable from
    /// `sunset` on (or as soon as the manifest itself goes stale).
    case deprecated(sunset: Date)
    /// Never negotiated again on this device. Kills are permanent while the stored
    /// ratchets are intact: a later manifest cannot revive the suite (see
    /// ``PolicyEngine``).
    case killed

    // Same wire shape Swift synthesises for this enum (`{"active":{}}`,
    // `{"deprecated":{"sunset":…}}`, `{"killed":{}}`), so manifests signed by earlier
    // versions decode unchanged.
    private enum CodingKeys: String, CodingKey { case active, deprecated, killed }
    private enum DeprecatedKeys: String, CodingKey { case sunset }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if container.contains(.killed) {
            self = .killed
        } else if container.contains(.deprecated) {
            let nested = try container.nestedContainer(keyedBy: DeprecatedKeys.self, forKey: .deprecated)
            self = .deprecated(sunset: try nested.decode(Date.self, forKey: .sunset))
        } else if container.contains(.active) {
            self = .active
        } else {
            self = .deprecated(sunset: .distantPast)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .active:
            _ = container.nestedContainer(keyedBy: DeprecatedKeys.self, forKey: .active)
        case .deprecated(let sunset):
            var nested = container.nestedContainer(keyedBy: DeprecatedKeys.self, forKey: .deprecated)
            try nested.encode(sunset, forKey: .sunset)
        case .killed:
            _ = container.nestedContainer(keyedBy: DeprecatedKeys.self, forKey: .killed)
        }
    }
}

/// The server's cipher-suite policy. The order of `entries` is the negotiation
/// ranking, most preferred first.
public struct SuiteManifest: Codable, Sendable, Equatable {
    public struct Entry: Codable, Sendable, Equatable {
        public let suite: SuiteID
        public let status: SuiteStatus

        public init(suite: SuiteID, status: SuiteStatus) {
            self.suite = suite
            self.status = status
        }
    }

    /// Strictly increasing. A device never accepts a sequence lower than one it has seen.
    public let sequence: UInt64
    public let issuedAt: Date
    public let expiresAt: Date
    /// The weakest class the server allows. Devices treat this as a ratchet: it can
    /// rise over time but never fall below the highest value already accepted.
    public let minimumClass: SecurityClass
    public let entries: [Entry]

    public init(sequence: UInt64, issuedAt: Date, expiresAt: Date, minimumClass: SecurityClass, entries: [Entry]) {
        self.sequence = sequence
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.minimumClass = minimumClass
        self.entries = entries
    }
}

/// A manifest exactly as it travels: the signed payload bytes plus two signatures.
///
/// Clients verify *before* parsing and parse exactly the bytes that were signed,
/// so there is no canonicalisation step for an attacker to exploit.
public struct SignedManifest: Codable, Sendable, Equatable {
    public let payload: Data
    /// Ed25519 over `ManifestCodec.signingContext || payload`.
    public let classicalSignature: Data
    /// ML-DSA-65 over the same bytes, with the same context string.
    public let postQuantumSignature: Data

    public init(payload: Data, classicalSignature: Data, postQuantumSignature: Data) {
        self.payload = payload
        self.classicalSignature = classicalSignature
        self.postQuantumSignature = postQuantumSignature
    }
}

/// A pinned manifest-signing identity compiled into the app: one Ed25519 key and one
/// ML-DSA-65 key. A manifest is trusted only if **both** signatures verify against
/// the same anchor, so forging one requires breaking both schemes.
public struct ManifestTrustAnchor: Sendable {
    let classical: Curve25519.Signing.PublicKey
    let postQuantum: MLDSA65.PublicKey

    public init(ed25519PublicKey: Data, mldsa65PublicKey: Data) throws {
        do {
            classical = try Curve25519.Signing.PublicKey(rawRepresentation: ed25519PublicKey)
            postQuantum = try MLDSA65.PublicKey(rawRepresentation: mldsa65PublicKey)
        } catch {
            throw CryptoAgilityError.manifestSignatureInvalid
        }
    }

    public var ed25519PublicKey: Data { classical.rawRepresentation }
    public var mldsa65PublicKey: Data { postQuantum.rawRepresentation }

    func verifies(_ manifest: SignedManifest) -> Bool {
        let message = ManifestCodec.signedBytes(manifest.payload)
        // Evaluate both, then combine: neither signature is optional.
        let classicalOK = classical.isValidSignature(manifest.classicalSignature, for: message)
        let postQuantumOK = postQuantum.isValidSignature(
            manifest.postQuantumSignature,
            for: message,
            context: ManifestCodec.signingContext
        )
        return classicalOK && postQuantumOK
    }
}

/// The server half: mints signed manifests. It ships in the library so tests and the
/// demo can produce real signatures; an app only ever needs ``ManifestTrustAnchor``.
public struct ManifestSigner: Sendable {
    private let classical: Curve25519.Signing.PrivateKey
    private let postQuantum: MLDSA65.PrivateKey

    /// Generates a fresh signing identity.
    public init() throws {
        classical = Curve25519.Signing.PrivateKey()
        do {
            postQuantum = try MLDSA65.PrivateKey()
        } catch {
            throw CryptoAgilityError.invalidKeyMaterial(.manifestSigningKey)
        }
    }

    public func trustAnchor() throws -> ManifestTrustAnchor {
        try ManifestTrustAnchor(
            ed25519PublicKey: classical.publicKey.rawRepresentation,
            mldsa65PublicKey: postQuantum.publicKey.rawRepresentation
        )
    }

    /// Refuses (with `manifestMalformed`) to sign a manifest that lists a suite twice,
    /// because every client would reject it.
    public func sign(_ manifest: SuiteManifest) throws -> SignedManifest {
        guard Set(manifest.entries.map(\.suite)).count == manifest.entries.count else {
            throw CryptoAgilityError.manifestMalformed
        }
        return try sign(payload: ManifestCodec.encode(manifest))
    }

    /// Signs arbitrary bytes. Meant for tests that exercise the parser with
    /// signed-but-malformed input. A real signing pipeline should sign only payloads
    /// produced by `ManifestCodec.encode`, so the server and every client parse the
    /// same JSON the same way.
    public func sign(payload: Data) throws -> SignedManifest {
        let message = ManifestCodec.signedBytes(payload)
        do {
            return SignedManifest(
                payload: payload,
                classicalSignature: try classical.signature(for: message),
                postQuantumSignature: try postQuantum.signature(for: message, context: ManifestCodec.signingContext)
            )
        } catch {
            throw CryptoAgilityError.manifestSignatureInvalid
        }
    }
}

public enum ManifestCodec {
    /// Domain separation, so a signature over a manifest can never be replayed as a
    /// signature over anything else the same keys might sign.
    public static let signingContext = Data("CryptoAgility.SuiteManifest.v1".utf8)

    static func signedBytes(_ payload: Data) -> Data {
        var bytes = signingContext
        bytes.append(payload)
        return bytes
    }

    public static func encode(_ manifest: SuiteManifest) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        do {
            return try encoder.encode(manifest)
        } catch {
            throw CryptoAgilityError.manifestMalformed
        }
    }

    /// Parses a verified payload. A manifest that lists the same suite twice is
    /// rejected as malformed: the ranking and the ratchets must never disagree about
    /// what one set of signed bytes means.
    static func decode(_ payload: Data) throws -> SuiteManifest {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let manifest: SuiteManifest
        do {
            manifest = try decoder.decode(SuiteManifest.self, from: payload)
        } catch {
            throw CryptoAgilityError.manifestMalformed
        }
        guard Set(manifest.entries.map(\.suite)).count == manifest.entries.count else {
            throw CryptoAgilityError.manifestMalformed
        }
        return manifest
    }
}
