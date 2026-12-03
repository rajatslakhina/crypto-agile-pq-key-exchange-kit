import CryptoKit
import Foundation

public struct MigrationReport: Sendable, Equatable {
    public enum StopReason: Sendable, Equatable {
        /// Every record was scanned.
        case completed
        /// The window's work budget ran out; the rest of the store was still scanned
        /// so `remaining` is exact.
        case budgetExhausted
        /// The task was cancelled (for example by a `BGProcessingTask` expiration
        /// handler). Scanning stopped at once; see `unscanned`.
        case cancelled
    }

    /// The suite records are being moved to: the highest-ranked suite the keyring
    /// holds a key for (normally `policy.preferred`).
    public let target: SuiteID
    public var rewrapped = 0
    /// Interrupted re-wraps from an earlier window that verified and were committed.
    public var recoveredPending = 0
    /// Interrupted re-wraps that failed verification or targeted a stale suite.
    public var discardedPending = 0
    /// Records whose re-wrap failed this window. They keep their old wrap and stay readable.
    public var failures: [String: CryptoAgilityError] = [:]
    /// Scanned records that still have to move to `target` (see ``RewrapMigrator``
    /// for which records move). Includes failed records that still have to move; a
    /// failure on a record that doesn't appears only in `failures`.
    public var remaining = 0
    /// Scanned records that don't have to move but sit on a suite the policy no longer
    /// permits (deprecated, unlisted, stale-dropped, unknown status, or killed but not
    /// passed as `killed`). They stay readable; a non-zero value after a full scan is
    /// how a caller sees data that stayed put instead of moving down.
    public var notPermitted = 0
    /// Records this window never looked at (non-zero only when cancelled).
    public var unscanned = 0
    public var stopReason: StopReason = .completed

    public init(target: SuiteID) {
        self.target = target
    }
}

/// Moves records' DEK wraps onto the target suite (the highest-ranked suite the
/// keyring holds a key for, normally `policy.preferred`), in bounded, resumable
/// windows sized for `BGProcessingTask`.
///
/// A record moves **up or sideways** whenever the target is at least as strong as
/// its current suite. It moves **down** only if its current suite is in `killed`
/// (pass ``PolicyEngine/migrationInputs()``, whose `killed` holds only signed kills).
/// A suite that is merely deprecated,
/// unlisted, dropped because the manifest is stale, or in a status this build
/// doesn't know is not a reason to downgrade: the record stays where it is (still
/// readable, since ``retirableSuites(_:)`` never reports that key), and
/// only new data follows the ranking. A kill of the stronger suite does move data
/// down; see the README's Limits.
///
/// Per record it unwraps the DEK, wraps it under the target suite, **verifies the new
/// wrap opens to the same DEK**, stages it, then commits it. A window that stops
/// between stage and commit leaves a pending wrap the next window verifies and
/// commits (or discards). Content ciphertext is never rewritten; ``RecordStore`` has
/// no method that could.
///
/// Only one window runs at a time *per instance*. A second call while one is in
/// flight returns ``WindowResult/alreadyRunning`` instead of interleaving with it
/// across `await`s, so create one long-lived migrator per store and share it.
public actor RewrapMigrator {
    public enum WindowResult: Sendable, Equatable {
        case ran(MigrationReport)
        case alreadyRunning
    }

    private let store: any RecordStore
    private let protector: RecordProtector
    private var isRunning = false
    /// Counts windows that started, so a retirement check can tell it overlapped one.
    private var windowsStarted = 0

    public init(store: any RecordStore, protector: RecordProtector) {
        self.store = store
        self.protector = protector
    }

    /// Runs one window.
    /// - Parameter killed: Killed suites, from ``PolicyEngine/migrationInputs()``
    ///   (signed kills only; never pass raw `tombstones`, which aren't signed). Only
    ///   these are moved *down* to a weaker target; with the default `[]` the migrator
    ///   never downgrades a record (see `MigrationReport.notPermitted`).
    /// - Parameter budget: Maximum units of work: one re-wrap attempt, one pending
    ///   recovery, or one discard of a stale pending wrap each. A re-wrap is two
    ///   writes (stage, then commit) and the others are one, so a window makes at
    ///   most `2 × budget` store writes, and `budget: 0` means zero writes. Negative
    ///   values are treated as zero.
    public func runWindow(policy: EffectivePolicy, killed: Set<SuiteID> = [], budget: Int) async throws -> WindowResult {
        guard !isRunning else { return .alreadyRunning }
        isRunning = true
        windowsStarted &+= 1
        defer { isRunning = false }

        guard let target = policy.ranking.first(where: { protector.keyring.privateKey(for: $0) != nil }) else {
            throw CryptoAgilityError.noWritableSuite
        }
        let budget = max(0, budget)
        var report = MigrationReport(target: target)
        var work = 0

        // A record still has to move if it isn't on the target and either the target
        // is at least as strong or its suite is killed (see `needsMove`).
        let stillToMove: (SuiteID) -> Bool = { current in
            current != target && self.needsMove(current, to: target, killed: killed)
        }
        // Counts a record this window leaves where it is.
        let tally: (SuiteID) -> Void = { current in
            if stillToMove(current) {
                report.remaining += 1
            } else if !policy.permits(current) {
                report.notPermitted += 1
            }
        }
        let ids = try await store.recordIDs()
        for (index, id) in ids.enumerated() {
            if Task.isCancelled {
                report.stopReason = .cancelled
                // `index` < `ids.count`, so this subtraction cannot go negative.
                report.unscanned = ids.count - index
                return .ran(report)
            }
            guard var record = try await store.record(id) else { continue }

            if let pending = record.pendingWrap {
                // A pending wrap is committed only if committing it is a move this
                // window would make anyway; one staged under an earlier policy that
                // would now be a downgrade falls through to the discard path.
                if pending.suite == target && stillToMove(record.wrap.suite) {
                    guard work < budget else {
                        // Leave the pending wrap for a later window; don't spend
                        // verification work this window can't commit.
                        report.stopReason = .budgetExhausted
                        tally(record.wrap.suite)
                        continue
                    }
                    if pendingIsValid(pending, for: record) {
                        do {
                            try await store.commitPendingWrap(for: id)
                            report.recoveredPending += 1
                        } catch {
                            report.failures[id] = .storeFailed(recordID: id)
                            tally(record.wrap.suite)
                        }
                        work += 1
                        continue
                    }
                }
                guard work < budget else {
                    report.stopReason = .budgetExhausted
                    tally(record.wrap.suite)
                    continue
                }
                work += 1
                do {
                    try await store.discardPendingWrap(for: id)
                } catch {
                    report.failures[id] = .storeFailed(recordID: id)
                    tally(record.wrap.suite)
                    continue
                }
                report.discardedPending += 1
                record.pendingWrap = nil
            }

            guard stillToMove(record.wrap.suite) else {
                tally(record.wrap.suite)
                continue
            }
            guard work < budget else {
                report.stopReason = .budgetExhausted
                report.remaining += 1
                continue
            }
            work += 1

            let newWrap: WrappedKey
            do {
                newWrap = try rewrap(record, to: target)
            } catch let error as CryptoAgilityError {
                report.failures[id] = error
                report.remaining += 1
                continue
            } catch {
                report.failures[id] = .rewrapVerificationFailed(recordID: id)
                report.remaining += 1
                continue
            }
            do {
                try await store.stagePendingWrap(newWrap, for: id)
                try await store.commitPendingWrap(for: id)
                report.rewrapped += 1
            } catch {
                // Whatever was written is either nothing or a verified pending wrap,
                // which the next window commits.
                report.failures[id] = .storeFailed(recordID: id)
                report.remaining += 1
            }
        }
        return .ran(report)
    }

    /// Suites whose private keys can be destroyed: the keyring holds a key for them,
    /// they are **permanently** unusable on this device, and no record (current or
    /// pending wrap) in *this store* references them.
    ///
    /// Permanently unusable means in `killed` (pass ``PolicyEngine/migrationInputs()``,
    /// whose `killed` holds only signed kills) or below `policy.floor`. The manifest part of that floor only rises on this
    /// device unless the stored floor is tampered with (see the README's Limits); the compiled part is this build's choice, so don't lower it in a later
    /// build once keys below it have been destroyed. A suite that is merely
    /// deprecated, unlisted, or dropped because the manifest is stale is *not*
    /// reported: a later manifest may permit it again. With the default `killed: []`
    /// only suites below the floor are reported. "Safe to destroy" covers this
    /// store's records only; if the same keyring also opens envelopes (it publishes a
    /// `KeyBundle`), check those separately. Never pass raw `tombstones` as `killed`:
    /// stored tombstones aren't signed, and a planted one would mark a live key as
    /// safe to destroy.
    ///
    /// This form retires below `policy.floor`, which includes the stored (unsigned)
    /// floor; prefer ``retirableSuites(_:)``, which uses only signed inputs.
    ///
    /// Returns `[]` (nothing safe to destroy yet) if a re-wrap window on this migrator
    /// is running when the check starts or starts before it finishes; windows are
    /// never refused because of a check. Retry after the window completes.
    public func retirableSuites(policy: EffectivePolicy, killed: Set<SuiteID> = []) async throws -> Set<SuiteID> {
        try await retirable(policy: policy, killed: killed, floor: policy.floor)
    }

    /// Returns `[]` (nothing safe to destroy yet) if a re-wrap window on this migrator
    /// is running when the check starts or starts before it finishes; windows are
    /// never refused because of a check. Retry after the window completes.
    ///
    /// The same check using only signed inputs from ``PolicyEngine/migrationInputs()``:
    /// signed kills and the signed floor. A tombstone or floor planted in stored state
    /// can never make a key look safe to destroy through this form.
    public func retirableSuites(_ inputs: MigrationInputs) async throws -> Set<SuiteID> {
        try await retirable(policy: inputs.policy, killed: inputs.killed, floor: inputs.signedFloor)
    }

    /// A scan racing a window could miss a record the window is moving onto a suite,
    /// so a check that overlaps any window on this migrator reports nothing (`[]`,
    /// i.e. nothing is safe to destroy yet): one running when it starts, or one
    /// started before it finishes. Windows are never refused because of a check.
    private func retirable(policy: EffectivePolicy, killed: Set<SuiteID>, floor: SecurityClass) async throws -> Set<SuiteID> {
        guard !isRunning else { return [] }
        let windowsAtStart = windowsStarted
        var candidates = protector.keyring.suites.filter { id in
            guard !policy.permits(id) else { return false }
            if killed.contains(id) { return true }
            guard let suite = protector.registry.suite(id) else { return false }
            return suite.securityClass < floor
        }
        for id in try await store.recordIDs() {
            guard let record = try await store.record(id) else { continue }
            candidates.remove(record.wrap.suite)
            if let pending = record.pendingWrap { candidates.remove(pending.suite) }
        }
        guard !isRunning, windowsStarted == windowsAtStart else { return [] }
        return candidates
    }

    /// Up or sideways always; down only off a killed suite. (A suite below the floor
    /// can't be stronger than a permitted target, so the floor needs no case here.)
    /// A suite this build can't classify is treated as needing to move.
    private func needsMove(_ current: SuiteID, to target: SuiteID, killed: Set<SuiteID>) -> Bool {
        guard let currentSuite = protector.registry.suite(current),
              let targetSuite = protector.registry.suite(target)
        else { return true }
        return targetSuite.securityClass >= currentSuite.securityClass || killed.contains(current)
    }

    private func rewrap(_ record: ProtectedRecord, to target: SuiteID) throws -> WrappedKey {
        let dek = try protector.unwrap(record.wrap, recordID: record.id)
        let newWrap = try protector.wrap(dek, recordID: record.id, suite: target)
        // Verify before anything is written: the new wrap must open to the same DEK.
        guard let reopened = try? protector.unwrap(newWrap, recordID: record.id),
              Self.bytes(reopened) == Self.bytes(dek)
        else {
            throw CryptoAgilityError.rewrapVerificationFailed(recordID: record.id)
        }
        return newWrap
    }

    private func pendingIsValid(_ pending: WrappedKey, for record: ProtectedRecord) -> Bool {
        guard let current = try? protector.unwrap(record.wrap, recordID: record.id),
              let staged = try? protector.unwrap(pending, recordID: record.id)
        else { return false }
        return Self.bytes(current) == Self.bytes(staged)
    }

    private static func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }
}
