import CryptoKit
import Foundation

/// A record's data-encryption key (DEK), sealed to the device keyring under one suite.
public struct WrappedKey: Codable, Sendable, Equatable {
    public let suite: SuiteID
    public let payload: SealedPayload

    public init(suite: SuiteID, payload: SealedPayload) {
        self.suite = suite
        self.payload = payload
    }
}

/// Data at rest as a two-level hierarchy: content is encrypted once with a random
/// AES-256-GCM key (the DEK), and only the DEK is sealed with a suite.
///
/// Changing suites therefore means re-sealing 32 bytes per record. The content
/// ciphertext is written once, at creation, and never again.
public struct ProtectedRecord: Codable, Sendable, Equatable {
    public let id: String
    public var wrap: WrappedKey
    /// A re-wrap that has been written but not yet committed. Present only if a
    /// migration window stopped between its two writes.
    public var pendingWrap: WrappedKey?
    /// AES-GCM combined form (nonce, ciphertext, tag). The record id is the AAD.
    public let sealedContent: Data

    public init(id: String, wrap: WrappedKey, pendingWrap: WrappedKey? = nil, sealedContent: Data) {
        self.id = id
        self.wrap = wrap
        self.pendingWrap = pendingWrap
        self.sealedContent = sealedContent
    }
}

/// Creates and reads ``ProtectedRecord``s with a device ``Keyring``.
///
/// Reading is allowed under any suite this build registers and the keyring holds a
/// key for, including suites the policy has killed. A kill stops new use; it must
/// not lock a user out of their own data before migration has moved it.
public struct RecordProtector: Sendable {
    public let registry: SuiteRegistry
    public let keyring: Keyring

    public init(keyring: Keyring, registry: SuiteRegistry = .standard) {
        self.keyring = keyring
        self.registry = registry
    }

    /// Encrypts `plaintext` and wraps its DEK under the policy's preferred suite.
    public func protect(_ plaintext: Data, id: String, policy: EffectivePolicy) throws -> ProtectedRecord {
        guard let suite = policy.ranking.first(where: { keyring.privateKey(for: $0) != nil }) else {
            throw CryptoAgilityError.noWritableSuite
        }
        let dek = SymmetricKey(size: .bits256)
        let box: AES.GCM.SealedBox
        do {
            box = try AES.GCM.seal(plaintext, using: dek, authenticating: Data(id.utf8))
        } catch {
            throw CryptoAgilityError.encryptionFailed("content.aes256gcm")
        }
        // `combined` is nil only for non-default nonce sizes; `seal` uses the default.
        guard let sealedContent = box.combined else { throw CryptoAgilityError.encryptionFailed("content.aes256gcm") }
        return ProtectedRecord(id: id, wrap: try wrap(dek, recordID: id, suite: suite), sealedContent: sealedContent)
    }

    public func read(_ record: ProtectedRecord) throws -> Data {
        let dek = try unwrap(record.wrap, recordID: record.id)
        do {
            let box = try AES.GCM.SealedBox(combined: record.sealedContent)
            return try AES.GCM.open(box, using: dek, authenticating: Data(record.id.utf8))
        } catch {
            throw CryptoAgilityError.decryptionFailed("content.aes256gcm")
        }
    }

    func wrap(_ dek: SymmetricKey, recordID: String, suite: SuiteID) throws -> WrappedKey {
        let cipher = try registry.require(suite)
        guard let publicKey = keyring.bundle.publicKey(for: suite) else { throw CryptoAgilityError.missingPrivateKey(suite) }
        let raw = dek.withUnsafeBytes { Data($0) }
        let payload = try cipher.seal(raw, to: publicKey, info: try Self.info(recordID: recordID, suite: suite), authenticating: Data())
        return WrappedKey(suite: suite, payload: payload)
    }

    func unwrap(_ wrapped: WrappedKey, recordID: String) throws -> SymmetricKey {
        let cipher = try registry.require(wrapped.suite)
        guard let privateKey = keyring.privateKey(for: wrapped.suite) else {
            throw CryptoAgilityError.missingPrivateKey(wrapped.suite)
        }
        let raw = try cipher.open(
            wrapped.payload,
            with: privateKey,
            info: try Self.info(recordID: recordID, suite: wrapped.suite),
            authenticating: Data()
        )
        return SymmetricKey(data: raw)
    }

    /// Binds a wrap to its record and suite, so a wrap can't be swapped onto another record.
    static func info(recordID: String, suite: SuiteID) throws -> Data {
        var transcript = try Transcript(label: "CryptoAgility.RecordKey.v1")
        try transcript.append(recordID)
        try transcript.append(suite.rawValue)
        return transcript.bytes
    }
}

/// Storage for protected records.
///
/// There is deliberately no method that writes `sealedContent` after insertion: the
/// migrator *cannot* touch content ciphertext, because this protocol gives it no way to.
public protocol RecordStore: Sendable {
    /// All record ids, in a stable order.
    func recordIDs() async throws -> [String]
    func record(_ id: String) async throws -> ProtectedRecord?
    /// First write of a re-wrap: stores `wrap` next to the record's current wrap.
    func stagePendingWrap(_ wrap: WrappedKey, for id: String) async throws
    /// Second write: the pending wrap replaces the current one.
    func commitPendingWrap(for id: String) async throws
    func discardPendingWrap(for id: String) async throws
}

public actor InMemoryRecordStore: RecordStore {
    private var order: [String] = []
    private var records: [String: ProtectedRecord] = [:]

    public init() {}

    /// Inserts a new record. Inserting an id that already exists replaces the record
    /// but keeps its original position.
    public func insert(_ record: ProtectedRecord) {
        if records[record.id] == nil { order.append(record.id) }
        records[record.id] = record
    }

    public func allRecords() -> [ProtectedRecord] { order.compactMap { records[$0] } }

    public func recordIDs() -> [String] { order }
    public func record(_ id: String) -> ProtectedRecord? { records[id] }

    public func stagePendingWrap(_ wrap: WrappedKey, for id: String) {
        records[id]?.pendingWrap = wrap
    }

    public func commitPendingWrap(for id: String) {
        guard var record = records[id], let pending = record.pendingWrap else { return }
        record.wrap = pending
        record.pendingWrap = nil
        records[id] = record
    }

    public func discardPendingWrap(for id: String) {
        records[id]?.pendingWrap = nil
    }
}
