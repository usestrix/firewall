import SwiftUI

/// The keys are the config file's.
struct FirewallSettings: Codable {
    var min_age_hours: Int
    var allow_window_minutes: Int
    var fail_open: Bool
    var telemetry: Bool
    var api_url: String
}

struct ShownSettings: Codable {
    var settings: FirewallSettings
    /// The config keys the organization set.
    var managed: [String]
}

struct SettingsView: View {
    static let id = "settings"
    /// The config's default `api_url`.
    private static let cloud = "https://app.strix.ai/api/v1"

    @ObservedObject var model: FirewallModel
    @State private var settings: FirewallSettings?
    @State private var managed: [String] = []
    @State private var selfHosted = false

    var body: some View {
        if let settings = Binding($settings) {
            Form {
                if !managed.isEmpty {
                    Label("Your organization sets the grayed-out settings.", systemImage: "building.2")
                        .foregroundStyle(.secondary)
                }
                Section("Packages") {
                    LabeledContent("Hold new versions back") {
                        number(settings.min_age_hours, unit: "hours")
                    }
                    .disabled(managed.contains("min_age_hours"))
                    LabeledContent("After allowing one, allow the rest for") {
                        number(settings.allow_window_minutes, unit: "minutes")
                    }
                    .disabled(managed.contains("allow_window_minutes"))
                    Toggle("Allow packages that can't be checked", isOn: settings.fail_open)
                        .disabled(managed.contains("fail_open"))
                }
                Section("Strix") {
                    Picker("Server", selection: $selfHosted) {
                        Text("Strix Cloud").tag(false)
                        Text("Custom").tag(true)
                    }
                    if selfHosted {
                        TextField("URL", text: settings.api_url, prompt: Text(Self.cloud))
                    }
                    Toggle("Send anonymized usage", isOn: settings.telemetry)
                        .disabled(managed.contains("telemetry"))
                }
            }
            .formStyle(.grouped)
            .frame(width: 480)
            .fixedSize()
            .safeAreaInset(edge: .bottom) {
                HStack {
                    Spacer()
                    Button("Save") {
                        if !selfHosted { settings.wrappedValue.api_url = Self.cloud }
                        Task { await model.save(settings.wrappedValue) }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.busy)
                }
                .padding([.horizontal, .bottom], 20)
            }
        } else {
            Text("Start screening to change settings.")
                .padding(40)
                .task {
                    let shown = await model.settings()
                    settings = shown?.settings
                    managed = shown?.managed ?? []
                    selfHosted = settings.map { $0.api_url != Self.cloud } ?? false
                }
        }
    }

    private func number(_ value: Binding<Int>, unit: String) -> some View {
        HStack {
            TextField("", value: value, format: .number)
                .labelsHidden()
                .multilineTextAlignment(.trailing)
                .frame(width: 60)
            Text(unit).foregroundStyle(.secondary)
        }
    }
}
