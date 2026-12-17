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
    /// Strix no longer accepts the sign-in.
    var expired: Bool
    /// Absent when Strix did not say.
    var organization: String?
}

struct Organization: Codable, Identifiable {
    var id: String
    var name: String
}

struct SettingsView: View {
    static let id = "settings"
    /// The config's default `api_url`.
    private static let cloud = "https://app.strix.ai/api/v1"

    @ObservedObject var model: FirewallModel
    @State private var shown: ShownSettings?
    @State private var selfHosted = false

    var body: some View {
        if let shown = Binding($shown) {
            let settings = shown.settings
            let managed = shown.wrappedValue.managed
            Form {
                if !managed.isEmpty {
                    Label("Your organization has preset some options.", systemImage: "building.2")
                        .foregroundStyle(.secondary)
                }
                Section("New versions") {
                    LabeledContent("Block packages newer than") {
                        number(settings.min_age_hours, unit: "hours")
                    }
                    .disabled(managed.contains("min_age_hours"))
                    LabeledContent {
                        number(settings.allow_window_minutes, unit: "minutes")
                    } label: {
                        Text("After you allow a new package, allow others for")
                        Text("0 allows only that package.")
                    }
                    .disabled(managed.contains("allow_window_minutes"))
                    Toggle("Allow installs when a check fails", isOn: settings.fail_open)
                        .disabled(managed.contains("fail_open"))
                }
                Section("Reporting") {
                    if shown.wrappedValue.signed_in {
                        LabeledContent("Reporting to") {
                            HStack {
                                Text(shown.wrappedValue.organization ?? "Signed in").foregroundStyle(.secondary)
                                Button("Sign Out") {
                                    Task {
                                        await model.signOut()
                                        await load()
                                    }
                                }
                                .disabled(model.busy)
                            }
                        }
                    } else {
                        LabeledContent("Sign in to") {
                            HStack {
                                Picker("", selection: $selfHosted) {
                                    Text("Strix").tag(false)
                                    Text("On-prem URL").tag(true)
                                }
                                .labelsHidden()
                                .fixedSize()
                                Button("Sign In") {
                                    Task {
                                        await model.save(chosen(settings.wrappedValue), signIn: true)
                                        await load()
                                    }
                                }
                                .disabled(model.busy)
                            }
                        }
                        if selfHosted {
                            TextField("URL", text: settings.api_url, prompt: Text(Self.cloud))
                        }
                        if let code = model.signInCode {
                            LabeledContent("Confirm this code in your browser") {
                                Text(code).monospaced().textSelection(.enabled)
                            }
                        }
                        if let organizations = model.signInOrganizations {
                            LabeledContent("Report to") {
                                Menu("Choose an organization") {
                                    ForEach(organizations) { organization in
                                        Button(organization.name) {
                                            Task {
                                                await model.signIn(to: organization)
                                                await load()
                                            }
                                        }
                                    }
                                }
                                .fixedSize()
                            }
                        }
                    }
                    Toggle("Share anonymous telemetry", isOn: settings.telemetry)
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
                        Task { await model.save(chosen(settings.wrappedValue)) }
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

    private func chosen(_ settings: FirewallSettings) -> FirewallSettings {
        var settings = settings
        if !selfHosted { settings.api_url = Self.cloud }
        return settings
    }

    private func load() async {
        guard let shown = await model.settings() else { return }
        self.shown = shown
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
