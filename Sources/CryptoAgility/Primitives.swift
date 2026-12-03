import Foundation

/// Stable, wire-visible name of a cipher suite.
///
/// A suite id is never reused. Changing an algorithm, a parameter set or a combiner
/// means minting a new id; that rule is what lets a kill switch be permanent
/// (see ``PolicyEngine``).
public struct SuiteID: RawRepresentable, Hashable, Comparable, Sendable, Codable,
    CustomStringConvertible, ExpressibleByStringLiteral
{
    public let rawValue: String

    public init(rawValue: String) { self.rawValue = rawValue }
    public init(_ rawValue: String) { self.rawValue = rawValue }
    public init(stringLiteral value: String) { self.rawValue = value }

    public var description: String { rawValue }

    public static func < (lhs: SuiteID, rhs: SuiteID) -> Bool { lhs.rawValue < rhs.rawValue }

    /// Ids with this prefix name things that aren't cipher suites. `SuiteRegistry`
    /// refuses to register them.
    public static let reservedPrefix = "reserved."

    public var isReserved: Bool { rawValue.hasPrefix(Self.reservedPrefix) }

    /// Not a cipher suite: names the AES-256-GCM layer that encrypts record content,
    /// in `encryptionFailed` / `decryptionFailed` errors from ``RecordProtector``.
    /// `SuiteRegistry` refuses reserved ids, so it can never be negotiated.
    public static let recordContent: SuiteID = "reserved.record-content.aes256gcm"
    /// Not a cipher suite: names the ML-DSA-65 manifest-signing key, in
    /// `invalidKeyMaterial` errors from ``ManifestSigner``.
    public static let manifestSigningKey: SuiteID = "reserved.manifest-signing.mldsa65"
}

/// What has to break before a suite's confidentiality is lost.
///
/// `hybridPostQuantum` ranks above `classical`: a hybrid suite combines a classical
/// and a post-quantum key exchange, so an attacker has to break both halves.
public enum SecurityClass: String, Codable, Sendable, CaseIterable, Comparable {
    case classical
    case hybridPostQuantum = "hybrid-pq"

    var rank: Int {
        switch self {
        case .classical: return 1
        case .hybridPostQuantum: return 2
        }
    }

    public static func < (lhs: SecurityClass, rhs: SecurityClass) -> Bool { lhs.rank < rhs.rank }

    /// Forward-compatible decoding: a class this build doesn't know (one a future
    /// server introduces as a manifest's `minimumClass`) decodes as the strictest
    /// class this build knows. The manifest is accepted rather than rejected, so its
    /// kills still apply; the floor can't be satisfied more strictly than that by a
    /// binary that doesn't know the newer class.
    ///
    /// Because the stored floor is a ratchet, this is **permanent** on that device,
    /// even after it updates to a build that knows the class: the stored value is
    /// `hybrid-pq`. A server must only introduce classes stronger than `hybrid-pq`,
    /// and must never send an unknown class to clients it still needs on classical.
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = SecurityClass(rawValue: raw) ?? .hybridPostQuantum
    }
}

/// Every failure the library reports. Each case is a distinct, actionable outcome;
/// nothing is reported as a generic "crypto error".
public enum CryptoAgilityError: Error, Equatable, Sendable {
    // Suites and keys
    case unknownSuite(SuiteID)
    case keySuiteMismatch(expected: SuiteID, actual: SuiteID)
    case invalidKeyMaterial(SuiteID)
    case decryptionFailed(SuiteID)
    case encryptionFailed(SuiteID)
    case fieldTooLarge

    // Manifest
    case manifestSignatureInvalid
    case manifestMalformed
    case manifestExpired
    case manifestNotYetValid
    case manifestRollback(current: UInt64, offered: UInt64)
    case manifestConflict(sequence: UInt64)

    // Negotiation and envelopes
    case noAcceptableSuite
    case suiteNotPermitted(SuiteID)
    case missingPrivateKey(SuiteID)
    case bundleMismatch
    case envelopeMalformed
    case downgradeDetected(chosen: SuiteID, expected: SuiteID)

    // Data at rest
    case noWritableSuite
    case rewrapVerificationFailed(recordID: String)
    case storeFailed(recordID: String)
}

/// Length-prefixed, label-separated byte encoding for anything that gets hashed or
/// bound into an HPKE `info` string. Every variable-length field carries a 4-byte
/// big-endian length and integers are fixed-width 8-byte big-endian, so for a given
/// field layout no two different values can encode to the same bytes.
struct Transcript {
    private(set) var bytes = Data()

    init(label: String) throws {
        try append(label)
    }

    mutating func append(_ data: Data) throws {
        // `UInt32(exactly:)` instead of `UInt32(_:)`: a field over 4 GiB is a thrown
        // error, never a trap.
        guard let length = UInt32(exactly: data.count) else { throw CryptoAgilityError.fieldTooLarge }
        var bigEndian = length.bigEndian
        withUnsafeBytes(of: &bigEndian) { bytes.append(contentsOf: $0) }
        bytes.append(data)
    }

    mutating func append(_ string: String) throws {
        try append(Data(string.utf8))
    }

    mutating func append(_ value: UInt64) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { bytes.append(contentsOf: $0) }
    }

    mutating func append(_ suites: [SuiteID]) throws {
        // A collection's count is never negative, so this conversion cannot trap.
        append(UInt64(suites.count))
        for suite in suites { try append(suite.rawValue) }
    }
}
