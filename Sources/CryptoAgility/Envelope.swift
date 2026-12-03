import CryptoKit
import Foundation

/// The public half of a ``Keyring``, as a recipient publishes it.
///
/// Authenticating the bundle (that it really belongs to `ownerID`) is the job of your
/// identity layer. This library binds the bundle's digest into every envelope, so a
/// bundle altered in transit is detected by the recipient.
public struct KeyBundle: Codable, Sendable, Equatable {
    public struct Key: Codable, Sendable, Equatable {
        public let suite: SuiteID
        public let publicKey: Data

        public init(suite: SuiteID, publicKey: Data) {
            self.suite = suite
            self.publicKey = publicKey
        }
    }

    public let ownerID: String
    public let keys: [Key]

    public init(ownerID: String, keys: [Key]) {
        self.ownerID = ownerID
        self.keys = keys
    }

    /// First key published for `suite`.
    public func publicKey(for suite: SuiteID) -> Data? {
        keys.first(where: { $0.suite == suite })?.publicKey
    }

    /// SHA-256 over a length-prefixed encoding of the owner and the keys sorted by
    /// suite, then by key bytes. Order-independent, and any added, removed or
    /// replaced key changes it.
    public func digest() throws -> Data {
        var transcript = try Transcript(label: "CryptoAgility.KeyBundle.v1")
        try transcript.append(ownerID)
        let sorted = keys.sorted { lhs, rhs in
            if lhs.suite != rhs.suite { return lhs.suite < rhs.suite }
            return lhs.publicKey.lexicographicallyPrecedes(rhs.publicKey)
        }
        // A collection's count is never negative, so this conversion cannot trap.
        transcript.append(UInt64(sorted.count))
        for key in sorted {
            try transcript.append(key.suite.rawValue)
            try transcript.append(key.publicKey)
        }
        return Data(SHA256.hash(data: transcript.bytes))
    }
}

/// A recipient's private keys, one per suite, plus the bundle it publishes.
///
/// Rotation means generating a new keyring and keeping the old one long enough to
/// open messages that were sealed to it.
public struct Keyring: Sendable {
    public let ownerID: String
    public let bundle: KeyBundle
    public let bundleDigest: Data
    private let privateKeys: [SuiteID: SuitePrivateKey]

    /// Generates a key pair for each listed suite. Unknown suites throw.
    public init(ownerID: String, suites: [SuiteID], registry: SuiteRegistry = .standard) throws {
        var privateKeys: [SuiteID: SuitePrivateKey] = [:]
        var published: [KeyBundle.Key] = []
        for id in Set(suites).sorted() {
            let pair = try registry.require(id).generateKeyPair()
            privateKeys[id] = pair.privateKey
            published.append(KeyBundle.Key(suite: id, publicKey: pair.publicKey))
        }
        let bundle = KeyBundle(ownerID: ownerID, keys: published)
        self.ownerID = ownerID
        self.bundle = bundle
        self.bundleDigest = try bundle.digest()
        self.privateKeys = privateKeys
    }

    public var suites: Set<SuiteID> { Set(privateKeys.keys) }

    public func privateKey(for suite: SuiteID) -> SuitePrivateKey? { privateKeys[suite] }
}

/// One sealed message plus everything the recipient needs to check how it was sealed.
///
/// `suite`, `senderManifestSequence`, `senderSupported` and the recipient's bundle
/// digest are all bound into the HPKE key schedule (`info`), so changing any of them
/// in transit makes decryption fail.
public struct Envelope: Codable, Sendable, Equatable {
    public let suite: SuiteID
    public let senderManifestSequence: UInt64
    /// The sender's permitted ranking at seal time, most preferred first.
    public let senderSupported: [SuiteID]
    /// The digest of the bundle the sender sealed to (diagnostic only; the recipient
    /// binds its *own* digest when it decrypts).
    public let recipientBundleDigest: Data
    public let payload: SealedPayload

    public init(
        suite: SuiteID,
        senderManifestSequence: UInt64,
        senderSupported: [SuiteID],
        recipientBundleDigest: Data,
        payload: SealedPayload
    ) {
        self.suite = suite
        self.senderManifestSequence = senderManifestSequence
        self.senderSupported = senderSupported
        self.recipientBundleDigest = recipientBundleDigest
        self.payload = payload
    }

    static func info(suite: SuiteID, sequence: UInt64, supported: [SuiteID], bundleDigest: Data) throws -> Data {
        var transcript = try Transcript(label: "CryptoAgility.Envelope.v1")
        try transcript.append(suite.rawValue)
        transcript.append(sequence)
        try transcript.append(supported)
        try transcript.append(bundleDigest)
        return transcript.bytes
    }
}

/// Raised to the caller when sender and recipient were on different manifests. The
/// message was still accepted (the suite is permitted by the recipient's policy),
/// but the ranking check that catches downgrades only runs when both sides evaluate
/// the same manifest.
public enum PolicyAdvisory: Equatable, Sendable {
    case manifestMismatch(sender: UInt64, recipient: UInt64)
}

public struct OpenedMessage: Sendable, Equatable {
    public let plaintext: Data
    public let suite: SuiteID
    public let advisory: PolicyAdvisory?
}

/// The sending side: picks a suite and seals.
public struct EnvelopeSealer: Sendable {
    public let registry: SuiteRegistry

    public init(registry: SuiteRegistry = .standard) {
        self.registry = registry
    }

    /// The highest-ranked suite the policy permits and the bundle has a key for.
    public func negotiate(bundle: KeyBundle, policy: EffectivePolicy) throws -> SuiteID {
        for id in policy.ranking where registry.suite(id) != nil && bundle.publicKey(for: id) != nil {
            return id
        }
        throw CryptoAgilityError.noAcceptableSuite
    }

    public func seal(
        _ plaintext: Data,
        to bundle: KeyBundle,
        policy: EffectivePolicy,
        associatedData: Data = Data()
    ) throws -> Envelope {
        let suite = try negotiate(bundle: bundle, policy: policy)
        return try seal(plaintext, to: bundle, suite: suite, policy: policy, associatedData: associatedData)
    }

    /// Seals with an explicitly chosen suite, for pinning a suite in a staged rollout
    /// or a test. The suite must still be permitted by `policy`. The recipient does
    /// not trust this choice: if a better suite was mutually available under the same
    /// manifest, it rejects the envelope with `downgradeDetected`.
    public func seal(
        _ plaintext: Data,
        to bundle: KeyBundle,
        suite: SuiteID,
        policy: EffectivePolicy,
        associatedData: Data = Data()
    ) throws -> Envelope {
        guard policy.permits(suite) else { throw CryptoAgilityError.suiteNotPermitted(suite) }
        let cipher = try registry.require(suite)
        guard let publicKey = bundle.publicKey(for: suite) else { throw CryptoAgilityError.noAcceptableSuite }
        let digest = try bundle.digest()
        let info = try Envelope.info(
            suite: suite,
            sequence: policy.manifestSequence,
            supported: policy.ranking,
            bundleDigest: digest
        )
        let payload = try cipher.seal(plaintext, to: publicKey, info: info, authenticating: associatedData)
        return Envelope(
            suite: suite,
            senderManifestSequence: policy.manifestSequence,
            senderSupported: policy.ranking,
            recipientBundleDigest: digest,
            payload: payload
        )
    }
}

/// The receiving side. It enforces its own policy and never trusts the sender's
/// choice of suite.
public struct EnvelopeOpener: Sendable {
    public let registry: SuiteRegistry

    public init(registry: SuiteRegistry = .standard) {
        self.registry = registry
    }

    /// Checks, in order:
    /// 1. the suite is permitted by the recipient's policy (`suiteNotPermitted`),
    /// 2. the envelope is self-consistent (`envelopeMalformed`),
    /// 3. it was sealed to this keyring's bundle (`bundleMismatch`),
    /// 4. it decrypts with the transcript recomputed from the recipient's own bundle
    ///    digest (`decryptionFailed`). This binds every header field to the sealer;
    ///    it doesn't authenticate who the sealer is,
    /// 5. if both sides used the same manifest, the sender picked the best mutually
    ///    available suite (`downgradeDetected`).
    public func open(
        _ envelope: Envelope,
        with keyring: Keyring,
        policy: EffectivePolicy,
        associatedData: Data = Data()
    ) throws -> OpenedMessage {
        guard policy.permits(envelope.suite) else { throw CryptoAgilityError.suiteNotPermitted(envelope.suite) }
        guard envelope.senderSupported.contains(envelope.suite) else { throw CryptoAgilityError.envelopeMalformed }
        guard envelope.recipientBundleDigest == keyring.bundleDigest else { throw CryptoAgilityError.bundleMismatch }
        let cipher = try registry.require(envelope.suite)
        guard let privateKey = keyring.privateKey(for: envelope.suite) else {
            throw CryptoAgilityError.missingPrivateKey(envelope.suite)
        }

        let info = try Envelope.info(
            suite: envelope.suite,
            sequence: envelope.senderManifestSequence,
            supported: envelope.senderSupported,
            bundleDigest: keyring.bundleDigest
        )
        let plaintext = try cipher.open(envelope.payload, with: privateKey, info: info, authenticating: associatedData)

        // From here on every header field is bound to whoever sealed the envelope
        // (integrity, not sender authentication: HPKE base mode doesn't identify the sender).
        guard envelope.senderManifestSequence == policy.manifestSequence else {
            return OpenedMessage(
                plaintext: plaintext,
                suite: envelope.suite,
                advisory: .manifestMismatch(sender: envelope.senderManifestSequence, recipient: policy.manifestSequence)
            )
        }
        let expected = policy.ranking.first { candidate in
            envelope.senderSupported.contains(candidate) && keyring.privateKey(for: candidate) != nil
        }
        if let expected, expected != envelope.suite {
            throw CryptoAgilityError.downgradeDetected(chosen: envelope.suite, expected: expected)
        }
        return OpenedMessage(plaintext: plaintext, suite: envelope.suite, advisory: nil)
    }
}
