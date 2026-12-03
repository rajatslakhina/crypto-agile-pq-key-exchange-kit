import CryptoAgility
import Observation
import SwiftUI

/// Main-actor façade over ``LabScenario`` for SwiftUI.
@MainActor
@Observable
public final class AgilityLab {
    public private(set) var negotiation: [LabRow] = []
    public private(set) var attacks: [LabRow] = []
    public private(set) var migration = MigrationSnapshot()
    public private(set) var lastReport: MigrationReport?
    public private(set) var isWorking = false
    public private(set) var failure: String?

    public let configuration: LabConfiguration
    private var scenario: LabScenario?

    public init(configuration: LabConfiguration) {
        self.configuration = configuration
    }

    public func prepare() async {
        guard scenario == nil else { return }
        do {
            let scenario = try LabScenario(configuration: configuration)
            self.scenario = scenario
            negotiation = try await scenario.negotiationRows()
            attacks = try await scenario.attackRows()
            migration = try await scenario.migrationSnapshot()
        } catch {
            failure = LabScenario.describe(error)
        }
    }

    public func runWindow() async {
        guard let scenario, !isWorking else { return }
        isWorking = true
        defer { isWorking = false }
        do {
            if let report = try await scenario.runWindow() { lastReport = report }
            migration = try await scenario.migrationSnapshot()
        } catch {
            failure = LabScenario.describe(error)
        }
    }
}

public enum LabTab: String, CaseIterable, Sendable {
    case negotiation, attacks, rewrap
}

public struct AgilityLabView: View {
    @State private var lab: AgilityLab
    @State private var tab: LabTab
    private let autoRunWindows: Int

    /// - Parameters:
    ///   - configuration: Compiled-in settings owned by the host app.
    ///   - initialTab: Tab to open on launch.
    ///   - autoRunWindows: Background windows to run on appear (for screenshots).
    public init(configuration: LabConfiguration, initialTab: LabTab = .negotiation, autoRunWindows: Int = 0) {
        _lab = State(initialValue: AgilityLab(configuration: configuration))
        _tab = State(initialValue: initialTab)
        self.autoRunWindows = max(0, autoRunWindows)
    }

    public var body: some View {
        TabView(selection: $tab) {
            Tab("Negotiate", systemImage: "arrow.left.arrow.right", value: LabTab.negotiation) {
                NavigationStack { negotiationList.navigationTitle("Suite negotiation") }
            }
            Tab("Attacks", systemImage: "shield.lefthalf.filled", value: LabTab.attacks) {
                NavigationStack { attackList.navigationTitle("Attacks") }
            }
            Tab("Re-wrap", systemImage: "key.horizontal", value: LabTab.rewrap) {
                NavigationStack { rewrapList.navigationTitle("Data at rest") }
            }
        }
        .task {
            await lab.prepare()
            for _ in 0..<autoRunWindows { await lab.runWindow() }
        }
    }

    // MARK: Negotiation

    private var negotiationList: some View {
        List {
            Section {
                Text("Each row seals a real HPKE message from an app to a server and opens it under the server's policy. Manifests are signed with Ed25519 and ML-DSA-65.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            if let failure = lab.failure { Section { Text(failure).foregroundStyle(.red) } }
            Section("App → server, per manifest") {
                ForEach(lab.negotiation) { RowView(row: $0) }
            }
        }
    }

    // MARK: Attacks

    private var attackList: some View {
        List {
            Section {
                let blocked = lab.attacks.filter { $0.verdict != .delivered }.count
                LabeledContent("Attacks defeated", value: "\(blocked) of \(lab.attacks.count)")
                    .font(.headline)
            }
            Section("Transport") {
                ForEach(lab.attacks.prefix(3)) { RowView(row: $0) }
            }
            Section("Policy manifest") {
                ForEach(lab.attacks.dropFirst(3)) { RowView(row: $0) }
            }
        }
    }

    // MARK: Re-wrap

    private var rewrapList: some View {
        List {
            Section {
                Text("\(lab.migration.total) notes were written under classical X25519. Manifest #3 kills it. Each background window re-seals up to \(lab.configuration.windowBudget) data keys under X-Wing; note ciphertext is never rewritten.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Section("Progress") {
                ProgressView(value: Double(lab.migration.onHybrid), total: Double(max(1, lab.migration.total)))
                LabeledContent("On X-Wing hybrid", value: "\(lab.migration.onHybrid)")
                LabeledContent("Still on classical", value: "\(lab.migration.onClassical)")
                LabeledContent("Windows run", value: "\(lab.migration.windowsRun)")
            }
            Section("Invariants") {
                LabeledContent("Notes readable", value: "\(lab.migration.readable) of \(lab.migration.total)")
                LabeledContent("Note ciphertext changed", value: "\(lab.migration.contentChanged)")
                LabeledContent("Interrupted re-wraps", value: "\(lab.migration.pending)")
                LabeledContent("Keys safe to destroy",
                               value: lab.migration.retirable.isEmpty ? "none yet" : lab.migration.retirable.map(LabScenario.name).joined(separator: ", "))
            }
            if let report = lab.lastReport {
                Section("Last window") {
                    LabeledContent("Re-wrapped", value: "\(report.rewrapped)")
                    LabeledContent("Remaining", value: "\(report.remaining)")
                    LabeledContent("Stopped because", value: Self.reason(report.stopReason))
                }
            }
            Section {
                Button {
                    Task { await lab.runWindow() }
                } label: {
                    Label("Run one background window", systemImage: "play.fill")
                }
                .disabled(lab.isWorking || lab.migration.total == 0)
            }
        }
    }

    private static func reason(_ reason: MigrationReport.StopReason) -> String {
        switch reason {
        case .completed: return "all records scanned"
        case .budgetExhausted: return "budget used up"
        case .cancelled: return "cancelled"
        }
    }
}

private struct RowView: View {
    let row: LabRow

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(color)
                .font(.title3)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(row.title).font(.subheadline.weight(.semibold))
                Text(row.detail).font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(row.title). \(label). \(row.detail)")
    }

    private var symbol: String {
        switch row.verdict {
        case .delivered: return "checkmark.circle.fill"
        case .blocked: return "xmark.shield.fill"
        case .refused: return "hand.raised.fill"
        }
    }

    private var color: Color {
        switch row.verdict {
        case .delivered: return .green
        case .blocked: return .red
        case .refused: return .orange
        }
    }

    private var label: String {
        switch row.verdict {
        case .delivered: return "Delivered"
        case .blocked: return "Blocked"
        case .refused: return "Refused"
        }
    }
}
