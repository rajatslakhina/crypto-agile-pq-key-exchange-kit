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

private extension View {
    /// Inline titles leave room for the rows; macOS has no title display mode.
    @ViewBuilder
    func navigationBarTitleDisplayModeInline() -> some View {
        #if os(iOS)
        navigationBarTitleDisplayMode(.inline)
        #else
        self
        #endif
    }

    @ViewBuilder
    func compactSectionSpacing() -> some View {
        #if os(iOS)
        listSectionSpacing(.compact)
        #else
        self
        #endif
    }
}

extension LabRow.Verdict {
    var symbol: String {
        switch self {
        case .delivered: return "checkmark.circle.fill"
        case .blocked: return "xmark.shield.fill"
        case .refused: return "hand.raised.fill"
        }
    }

    var color: Color {
        switch self {
        case .delivered: return .green
        case .blocked: return .red
        case .refused: return .orange
        }
    }

    var label: String {
        switch self {
        case .delivered: return "Delivered"
        case .blocked: return "Blocked"
        case .refused: return "Refused"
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
                NavigationStack { negotiationList.navigationTitle("Suite negotiation").navigationBarTitleDisplayModeInline() }
            }
            Tab("Attacks", systemImage: "shield.lefthalf.filled", value: LabTab.attacks) {
                NavigationStack { attackList.navigationTitle("Attacks").navigationBarTitleDisplayModeInline() }
            }
            Tab("Re-wrap", systemImage: "key.horizontal", value: LabTab.rewrap) {
                NavigationStack { rewrapList.navigationTitle("Data at rest").navigationBarTitleDisplayModeInline() }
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
                Text("Every row seals a real HPKE message to a server and opens it under the server's policy.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            if let failure = lab.failure { Section { Text(failure).foregroundStyle(.red) } }
            Section("At a glance") { matrix }
            sections(lab.negotiation)
        }
        .compactSectionSpacing()
    }

    /// Apps down the side, manifests across the top.
    private var matrix: some View {
        Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 10) {
            GridRow {
                Text("")
                ForEach(1...3, id: \.self) { Text("Manifest #\($0)").font(.caption.weight(.semibold)).foregroundStyle(.secondary) }
            }
            matrixRow("Current app", ids: ["current-0", "current-1", "current-2"])
            matrixRow("Legacy app", ids: ["legacy-0", "legacy-1", "legacy-2"])
            matrixRow("Legacy, missed #3", ids: [nil, nil, "legacy-stale"])
        }
        .padding(.vertical, 4)
    }

    /// One cell per manifest; a nil id leaves the cell empty.
    private func matrixRow(_ title: String, ids: [String?]) -> some View {
        GridRow {
            Text(title).font(.subheadline.weight(.semibold))
            ForEach(Array(ids.enumerated()), id: \.offset) { index, id in
                if let id, let row = lab.negotiation.first(where: { $0.id == id }) {
                    HStack(spacing: 4) {
                        Image(systemName: row.verdict.symbol).foregroundStyle(row.verdict.color)
                        Text(Self.badge(row)).font(.caption)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityLabel("\(title), manifest \(index + 1): \(row.detail)")
                } else {
                    Text("–").foregroundStyle(.secondary)
                }
            }
        }
    }

    private static func badge(_ row: LabRow) -> String {
        switch row.verdict {
        case .delivered: return row.suite == LabScenario.hybrid ? "X-Wing" : "classical"
        case .blocked: return "rejected"
        case .refused: return "refuses"
        }
    }

    // MARK: Attacks

    private var attackList: some View {
        List {
            Section {
                let defeated = lab.attacks.filter { $0.verdict != .delivered }.count
                LabeledContent("Attacks defeated", value: "\(defeated) of \(lab.attacks.count)")
                    .font(.headline)
            }
            if let failure = lab.failure { Section { Text(failure).foregroundStyle(.red) } }
            sections(lab.attacks)
        }
        .compactSectionSpacing()
    }

    /// One `Section` per distinct `LabRow.section`, in first-appearance order.
    @ViewBuilder
    private func sections(_ rows: [LabRow]) -> some View {
        let names = rows.reduce(into: [String]()) { names, row in
            if !names.contains(row.section) { names.append(row.section) }
        }
        ForEach(names, id: \.self) { name in
            Section(name) {
                ForEach(rows.filter { $0.section == name }) { RowView(row: $0) }
            }
        }
    }

    // MARK: Re-wrap

    private var rewrapList: some View {
        List {
            Section {
                Text("\(lab.migration.total) notes were written under classical X25519, then manifest #3 killed it. Each background window re-seals up to \(lab.configuration.windowBudget) note keys under X-Wing.")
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
        .compactSectionSpacing()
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
            Image(systemName: row.verdict.symbol)
                .foregroundStyle(row.verdict.color)
                .font(.title3)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(row.title).font(.subheadline.weight(.semibold))
                Text(row.detail).font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(row.title). \(row.verdict.label). \(row.detail)")
    }
}
