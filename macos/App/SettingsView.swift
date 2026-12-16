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
    var signed_in: Bool
}

struct SettingsView: View {
    static let id = "settings"
    /// The config's default `api_url`.
    private static let cloud = "https://app.strix.ai/api/v1"

    @ObservedObject var model: FirewallModel
    @State private var settings: FirewallSettings?
    @State private var managed: [String] = []
    @State private var signedIn = false
    @State private var selfHosted = false

    var body: some View {
        if let settings = Binding($settings) {
            Form {
                if !managed.isEmpty {
                    Label("Your organization has set some options.", systemImage: "building.2")
                        .foregroundStyle(.secondary)
                }
                Section("New versions") {
                    LabeledContent("Block packages newer than") {
                        number(settings.min_age_hours, unit: "hours")
                    }
                    .disabled(managed.contains("min_age_hours"))
                    LabeledContent("After you allow one, allow others for") {
                        number(settings.allow_window_minutes, unit: "minutes")
                    }
                    .disabled(managed.contains("allow_window_minutes"))
                    Toggle("Allow installs when a check fails", isOn: settings.fail_open)
                        .disabled(managed.contains("fail_open"))
                }
                Section("My Strix Org") {
                    LabeledContent(signedIn ? "Signed in" : "Not signed in") {
                        Button(signedIn ? "Sign in again" : "Sign in with Strix") {
                            Task {
                                await model.signIn()
                                await load()
                            }
                        }
                        .disabled(model.busy)
                    }
                    Picker("Server", selection: $selfHosted) {
                        Text("Strix").tag(false)
                        Text("Custom").tag(true)
                    }
                    if selfHosted {
                        TextField("URL", text: settings.api_url, prompt: Text(Self.cloud))
                    }
                    Toggle("Share anonymous usage data", isOn: settings.telemetry)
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
                .task { await load() }
        }
    }

    private func load() async {
        guard let shown = await model.settings() else { return }
        settings = shown.settings
        managed = shown.managed
        signedIn = shown.signed_in
        selfHosted = shown.settings.api_url != Self.cloud
    }

    private func number(_ value: Binding<Int>, unit: String) -> some View {
        HStack {
            TextField("", value: value, format: .number)
                .labelsHidden()
                .multilineTextAlignment(.trailing)
                .textFieldStyle(.roundedBorder)
                .frame(width: 60)
            Stepper("", value: value, in: 0...8760)
                .labelsHidden()
            Text(unit).foregroundStyle(.secondary).frame(width: 54, alignment: .leading)
        }
    }
}
