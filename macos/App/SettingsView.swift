import SwiftUI

/// The keys are the config file's.
struct FirewallSettings: Codable {
    var min_age_hours: Int
    var allow_window_minutes: Int
    var fail_open: Bool
    var telemetry: Bool
    var api_url: String
}

struct SettingsView: View {
    static let id = "settings"

    @ObservedObject var model: FirewallModel
    @State private var settings: FirewallSettings?

    var body: some View {
        if let settings = Binding($settings) {
            Form {
                Section("Packages") {
                    LabeledContent("Hold new versions back") {
                        number(settings.min_age_hours, unit: "hours")
                    }
                    LabeledContent("After allowing one, allow the rest for") {
                        number(settings.allow_window_minutes, unit: "minutes")
                    }
                    Toggle("Allow packages that can't be checked", isOn: settings.fail_open)
                }
                Section("Strix") {
                    TextField("Server", text: settings.api_url)
                    Toggle("Send anonymized usage", isOn: settings.telemetry)
                }
            }
            .formStyle(.grouped)
            .frame(width: 480)
            .fixedSize()
            .safeAreaInset(edge: .bottom) {
                HStack {
                    Spacer()
                    Button("Save") {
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
                .task { settings = await model.settings() }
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
