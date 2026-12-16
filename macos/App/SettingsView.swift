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
        Form {
            if let settings = Binding($settings) {
                TextField("Hold new versions back (hours)", value: settings.min_age_hours, format: .number)
                TextField("After allowing one, allow the rest (minutes)", value: settings.allow_window_minutes, format: .number)
                Toggle("Allow packages that can't be checked", isOn: settings.fail_open)
                Toggle("Send anonymized usage to Strix", isOn: settings.telemetry)
                TextField("Strix server", text: settings.api_url)
                Button("Save") {
                    Task { await model.save(settings.wrappedValue) }
                }
                .disabled(model.busy)
            } else {
                Text("Start screening to change settings.")
            }
        }
        .padding()
        .frame(width: 460)
        .task { settings = await model.settings() }
    }
}
