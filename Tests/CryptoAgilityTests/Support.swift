import Foundation
import Synchronization
import XCTest
@testable import CryptoAgility

let hybrid = XWingHybridSuite.id
let classical = X25519ClassicalSuite.id
let t0 = Date(timeIntervalSince1970: 1_800_000_000)

func manifest(
    _ sequence: UInt64,
    floor: SecurityClass = .classical,
    issued: Date = t0.addingTimeInterval(-60),
    expires: Date = t0.addingTimeInterval(86_400),
    _ entries: [(SuiteID, SuiteStatus)]
) -> SuiteManifest {
    SuiteManifest(
        sequence: sequence,
        issuedAt: issued,
        expiresAt: expires,
        minimumClass: floor,
        entries: entries.map { SuiteManifest.Entry(suite: $0.0, status: $0.1) }
    )
}

func policy(_ ranking: [SuiteID], sequence: UInt64 = 1, floor: SecurityClass = .classical) -> EffectivePolicy {
    EffectivePolicy(manifestSequence: sequence, floor: floor, isStale: false, ranking: ranking)
}

final class TestClock: Sendable {
    private let value: Mutex<Date>
    init(_ start: Date = t0) { value = Mutex(start) }
    var now: Date { value.withLock { $0 } }
    func set(_ date: Date) { value.withLock { $0 = date } }
}

/// A store whose `save` can be made to fail.
final class FailingPolicyStore: PolicyStateStore {
    private let inner = InMemoryPolicyStateStore()
    private let failSaves = Mutex(false)
    func setFailing(_ failing: Bool) { failSaves.withLock { $0 = failing } }
    func load() throws -> PolicyState? { try inner.load() }
    func save(_ state: PolicyState) throws {
        if failSaves.withLock({ $0 }) { throw CocoaError(.fileWriteUnknown) }
        try inner.save(state)
    }
}

/// A deliberately broken hybrid suite: real keys and real `open`, but `seal`
/// returns garbage ciphertext. Anything that writes its output without verifying
/// it would corrupt data.
struct GarbageSealingSuite: CipherSuite {
    private let real = XWingHybridSuite()
    var id: SuiteID { XWingHybridSuite.id }
    var securityClass: SecurityClass { .hybridPostQuantum }
    func generateKeyPair() throws -> SuiteKeyPair { try real.generateKeyPair() }
    func seal(_ plaintext: Data, to publicKey: Data, info: Data, authenticating aad: Data) throws -> SealedPayload {
        let sealed = try real.seal(plaintext, to: publicKey, info: info, authenticating: aad)
        return SealedPayload(encapsulatedKey: sealed.encapsulatedKey, ciphertext: Data(repeating: 0xAB, count: sealed.ciphertext.count))
    }
    func open(_ payload: SealedPayload, with privateKey: SuitePrivateKey, info: Data, authenticating aad: Data) throws -> Data {
        try real.open(payload, with: privateKey, info: info, authenticating: aad)
    }
}

/// Forwards to an in-memory store; `commitPendingWrap` throws for the first `failures` calls,
/// simulating a window killed between the stage and commit writes.
actor FaultInjectingStore: RecordStore {
    let inner: InMemoryRecordStore
    private var failuresLeft: Int
    init(inner: InMemoryRecordStore, failCommits: Int) {
        self.inner = inner
        failuresLeft = failCommits
    }
    func recordIDs() async throws -> [String] { await inner.recordIDs() }
    func record(_ id: String) async throws -> ProtectedRecord? { await inner.record(id) }
    func stagePendingWrap(_ wrap: WrappedKey, for id: String) async throws { await inner.stagePendingWrap(wrap, for: id) }
    func commitPendingWrap(for id: String) async throws {
        if failuresLeft > 0 {
            failuresLeft -= 1
            throw CocoaError(.fileWriteUnknown)
        }
        await inner.commitPendingWrap(for: id)
    }
    func discardPendingWrap(for id: String) async throws { await inner.discardPendingWrap(for: id) }
}

/// Holds the first `recordIDs()` call until `open()`, so a test can start a second
/// window while the first is genuinely suspended inside the migrator.
actor GatedStore: RecordStore {
    let inner: InMemoryRecordStore
    private var entered = false
    private var isOpen = false
    private var calls = 0
    private var enteredWaiters: [CheckedContinuation<Void, Never>] = []
    private var gate: CheckedContinuation<Void, Never>?

    init(inner: InMemoryRecordStore) { self.inner = inner }

    func waitUntilEntered() async {
        if entered { return }
        await withCheckedContinuation { enteredWaiters.append($0) }
    }

    func open() {
        isOpen = true
        gate?.resume()
        gate = nil
    }

    /// Only the first call is held. If the migrator lacked its single-flight guard,
    /// a second window would pass straight through and the test's
    /// `.alreadyRunning` assertion would fail instead of hanging.
    func recordIDs() async throws -> [String] {
        calls += 1
        guard calls == 1 else { return await inner.recordIDs() }
        entered = true
        let waiters = enteredWaiters
        enteredWaiters = []
        waiters.forEach { $0.resume() }
        if !isOpen { await withCheckedContinuation { gate = $0 } }
        return await inner.recordIDs()
    }
    func record(_ id: String) async throws -> ProtectedRecord? { await inner.record(id) }
    func stagePendingWrap(_ wrap: WrappedKey, for id: String) async throws { await inner.stagePendingWrap(wrap, for: id) }
    func commitPendingWrap(for id: String) async throws { await inner.commitPendingWrap(for: id) }
    func discardPendingWrap(for id: String) async throws { await inner.discardPendingWrap(for: id) }
}

/// Forwards to an in-memory store, but `discardPendingWrap` always throws.
actor DiscardFailingStore: RecordStore {
    let inner: InMemoryRecordStore
    init(inner: InMemoryRecordStore) { self.inner = inner }
    func recordIDs() async throws -> [String] { await inner.recordIDs() }
    func record(_ id: String) async throws -> ProtectedRecord? { await inner.record(id) }
    func stagePendingWrap(_ wrap: WrappedKey, for id: String) async throws { await inner.stagePendingWrap(wrap, for: id) }
    func commitPendingWrap(for id: String) async throws { await inner.commitPendingWrap(for: id) }
    func discardPendingWrap(for id: String) async throws { throw CocoaError(.fileWriteUnknown) }
}

/// Cancels the calling task during the `cancelOnFetch`-th `record(_:)` call.
actor CancellingStore: RecordStore {
    let inner: InMemoryRecordStore
    private let cancelOnFetch: Int
    private var fetches = 0
    init(inner: InMemoryRecordStore, cancelOnFetch: Int) {
        self.inner = inner
        self.cancelOnFetch = cancelOnFetch
    }
    func recordIDs() async throws -> [String] { await inner.recordIDs() }
    func record(_ id: String) async throws -> ProtectedRecord? {
        fetches += 1
        if fetches == cancelOnFetch { withUnsafeCurrentTask { $0?.cancel() } }
        return await inner.record(id)
    }
    func stagePendingWrap(_ wrap: WrappedKey, for id: String) async throws { await inner.stagePendingWrap(wrap, for: id) }
    func commitPendingWrap(for id: String) async throws { await inner.commitPendingWrap(for: id) }
    func discardPendingWrap(for id: String) async throws { await inner.discardPendingWrap(for: id) }
}

func XCTAssertThrows<T>(
    _ expected: CryptoAgilityError,
    _ expression: @autoclosure () throws -> T,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    do {
        _ = try expression()
        XCTFail("Expected \(expected), but no error was thrown", file: file, line: line)
    } catch let error as CryptoAgilityError {
        XCTAssertEqual(error, expected, file: file, line: line)
    } catch {
        XCTFail("Expected \(expected), got \(error)", file: file, line: line)
    }
}

func assertThrowsAsync<T>(
    _ expected: CryptoAgilityError,
    file: StaticString = #filePath,
    line: UInt = #line,
    _ expression: () async throws -> T
) async {
    do {
        _ = try await expression()
        XCTFail("Expected \(expected), but no error was thrown", file: file, line: line)
    } catch let error as CryptoAgilityError {
        XCTAssertEqual(error, expected, file: file, line: line)
    } catch {
        XCTFail("Expected \(expected), got \(error)", file: file, line: line)
    }
}

/// Holds the first and the second `recordIDs()` call separately until each is
/// opened, so a test can order a window and a retirement check precisely.
actor TwoGateStore: RecordStore {
    let inner: InMemoryRecordStore
    private var calls = 0
    private(set) var firstEntered = false
    private(set) var secondEntered = false
    private var gates: [Int: CheckedContinuation<Void, Never>] = [:]
    private var opened: Set<Int> = []

    init(inner: InMemoryRecordStore) { self.inner = inner }

    func open(_ call: Int) {
        opened.insert(call)
        gates.removeValue(forKey: call)?.resume()
    }

    func recordIDs() async throws -> [String] {
        calls += 1
        let call = calls
        if call == 1 { firstEntered = true }
        if call == 2 { secondEntered = true }
        if call <= 2, !opened.contains(call) {
            await withCheckedContinuation { gates[call] = $0 }
        }
        return await inner.recordIDs()
    }
    func record(_ id: String) async throws -> ProtectedRecord? { await inner.record(id) }
    func stagePendingWrap(_ wrap: WrappedKey, for id: String) async throws { await inner.stagePendingWrap(wrap, for: id) }
    func commitPendingWrap(for id: String) async throws { await inner.commitPendingWrap(for: id) }
    func discardPendingWrap(for id: String) async throws { await inner.discardPendingWrap(for: id) }
}

actor Flag {
    private(set) var isSet = false
    func set() { isSet = true }
}
