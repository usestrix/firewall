import AppKit

enum Updates {
    static let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""

    static let checkInterval: Duration = .seconds(4 * 60 * 60)

    static var skipped: String? { UserDefaults.standard.string(forKey: "skippedUpdate") }

    private struct Release: Decodable {
        let tag_name: String
    }

    /// The latest release's version, when it is newer than this app.
    static func available() async -> String? {
        let latest = URL(string: "https://api.github.com/repos/usestrix/firewall/releases/latest")!
        guard let (data, _) = try? await URLSession.shared.data(from: latest),
              let release = try? JSONDecoder().decode(Release.self, from: data) else { return nil }
        let version = release.tag_name.hasPrefix("v") ? String(release.tag_name.dropFirst()) : release.tag_name
        return version.compare(current, options: .numeric) == .orderedDescending ? version : nil
    }

    /// Installs the update, or opens its download page if it can't be fetched.
    static func install(_ version: String) async {
        let pkg = URL(string: "https://github.com/usestrix/firewall/releases/download/v\(version)/Firewall.pkg")!
        let installer = FileManager.default.temporaryDirectory.appendingPathComponent("Firewall.pkg")
        do {
            let (file, response) = try await URLSession.shared.download(from: pkg)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
            try? FileManager.default.removeItem(at: installer)
            try FileManager.default.moveItem(at: file, to: installer)
            await run(installer.path)
        } catch {
            NSWorkspace.shared.open(pkg)
        }
    }

    /// Runs as root behind an admin prompt, so only a notarized package from this app's own team is installed.
    /// The package's postinstall relaunches the app.
    @MainActor private static func run(_ package: String) {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var signing: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &signing) == errSecSuccess,
              let team = (signing as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String else { return }
        let command = "signer=$(spctl -a -vv -t install '\(package)' 2>&1) && echo \\\"$signer\\\" | grep -q '(\(team))$' && installer -pkg '\(package)' -target /"
        NSAppleScript(source: "do shell script \"\(command)\" with administrator privileges")?.executeAndReturnError(nil)
    }

    @MainActor static func prompt(_ version: String) {
        let alert = NSAlert()
        alert.messageText = "Firewall \(version) is available"
        alert.informativeText = "You have \(current). Updating asks for your password and restarts Firewall."
        alert.addButton(withTitle: "Update")
        alert.addButton(withTitle: "Later")
        alert.addButton(withTitle: "Skip This Update")
        NSApp.activate(ignoringOtherApps: true)
        switch alert.runModal() {
        case .alertFirstButtonReturn: Task { await install(version) }
        case .alertThirdButtonReturn: UserDefaults.standard.set(version, forKey: "skippedUpdate")
        default: break
        }
    }

    @MainActor static func reportNone() {
        let alert = NSAlert()
        alert.messageText = "No update available"
        alert.informativeText = "You have \(current)."
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }
}
