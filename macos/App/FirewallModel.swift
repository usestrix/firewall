import AppKit
import NetworkExtension
import OSLog
import Security
import ServiceManagement
import SystemExtensions

enum StepStatus: Equatable {
    case pending
    case running(String)
    /// Waiting on the user to do something outside the app.
    case needsAction(String)
    case done(String)
    case failed(String)

    var detail: String {
        switch self {
        case .pending: return "Not started"
        case let .running(text), let .needsAction(text), let .done(text), let .failed(text): return text
        }
    }

    var isFailed: Bool {
        if case .failed = self { return true }
        return false
    }
}

enum FirewallError: Error, LocalizedError {
    case extensionUnavailable
    case screeningDidNotStart(NEVPNStatus)
    case extensionStopped(String)
    case extensionRefused(String)

    var errorDescription: String? {
        switch self {
        case .extensionUnavailable: return "The extension is not running"
        case let .screeningDidNotStart(status): return "Screening did not start (\(status.label))"
        case let .extensionRefused(reply): return "The extension replied \(reply)"
        case let .extensionStopped(reason):
            return "The extension stopped: \(reason). Its log: log show --last 5m --predicate 'subsystem BEGINSWITH \"\(FirewallIDs.appBundleID)\"'"
        }
    }
}

@MainActor
final class FirewallModel: NSObject, ObservableObject {
    @Published private(set) var extensionStep = StepStatus.pending
    @Published private(set) var screeningStep = StepStatus.pending
    @Published private(set) var trustStep = StepStatus.pending
    @Published private var operations = 0
    var busy: Bool { operations > 0 }
    @Published private(set) var awaitingApproval = false
    @Published private(set) var completed = false
    @Published private(set) var removed = false
    @Published private(set) var screening = false
    @Published private(set) var blocked: [BlockedPackage] = []
    @Published private(set) var update: String?
    /// The code the browser asks the user to confirm, while a sign-in waits.
    @Published private(set) var signInCode: String?
    @Published private(set) var signedIn = false
    /// The user's organizations, while a sign-in waits for which one to report to.
    @Published private(set) var signInOrganizations: [Organization]?

    private let logger = Logger(subsystem: FirewallIDs.appBundleID, category: "installer")
    private var pendingRequest: (request: OSSystemExtensionRequest, continuation: CheckedContinuation<Void, Error>)?
    private var statusObserver: NSObjectProtocol?
    // NE only posts status notifications for connections that are still referenced.
    @Published private var watched: NETransparentProxyManager?
    var configured: Bool { watched != nil }

    override init() {
        super.init()
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let connection = note.object as? NEVPNConnection else { return }
            let running = connection.status == .connected
            Task { @MainActor in
                self?.screening = running
                // Signing in or out restarts the extension.
                if running { _ = await self?.settings() }
            }
        }
        if CommandLine.arguments.contains("--install") {
            Task { await install() }
        }
        Task { await watchBlocks() }
        Task { await watchUpdates() }
        Task { await watchSignIn() }
    }

    // MARK: - Flows

    func refresh() async {
        if let manager = try? await loadManager() {
            watched = manager
            // Nothing starts the tunnel at boot, so the app does once it is set up and not paused.
            if manager.isEnabled && manager.connection.status == .disconnected {
                try? manager.connection.startVPNTunnel()
            }
            if manager.isEnabled {
                screeningStep = .done("Enabled (\(manager.connection.status.label))")
            }
            screening = manager.connection.status == .connected
        }
        _ = await settings()
        if let pem = try? await providerMessage("ca"), let certificate = try? TrustStore.certificate(pem: pem),
           TrustStore.isTrusted(certificate) {
            trustStep = .done(TrustStore.fingerprint(certificate))
        }
    }

    func install() async {
        operations += 1
        defer { operations -= 1 }
        removed = false

        guard CompetingExtensions.confirmInstall() else {
            log("Install cancelled: other network extensions are active")
            return
        }

        guard await stage(\.extensionStep, running: "Submitting activation request",
                          work: {
                              try await self.submit(.activationRequest(
                                  forExtensionWithIdentifier: FirewallIDs.extensionBundleID, queue: .main))
                              return "Activated"
                          }),
              await stage(\.screeningStep, running: "Saving the network configuration",
                          work: startScreening),
              await stage(\.trustStep, running: "Waiting for the extension's CA",
                          work: trustCertificateAuthority)
        else { return }

        do {
            try SMAppService.mainApp.register()
        } catch {
            log("Could not open the app at login: \(error.localizedDescription)")
        }
        completed = true
        log("Setup complete")
        offerRestart()
    }

    /// Apps opened before setup, terminals included, only get the environment the env agent sets once reopened.
    private func offerRestart() {
        let alert = NSAlert()
        alert.messageText = "Restart to finish setting up"
        alert.informativeText = "Apps that were already open, such as terminals, can't install packages until they're reopened. Restarting reopens them all."
        alert.addButton(withTitle: "Restart")
        alert.addButton(withTitle: "Later")
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let osascript = Process()
        osascript.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        osascript.arguments = ["-e", "tell application \"loginwindow\" to «event aevtrest»"]
        try? osascript.run()
    }

    /// After the admin gate, every stage runs even if an earlier one fails, so a partial uninstall never strands the rest.
    func uninstall() async {
        operations += 1
        defer { operations -= 1 }
        completed = false
        removed = false
        // Stop waiting on an activation the user never approved; the deactivation below withdraws it.
        if let pending = pendingRequest {
            finishRequest(pending.request, .failure(CocoaError(.userCancelled)))
        }

        // Install needs admin, so uninstall does too: untrusting the CA prompts for it, and a cancel stops here.
        guard await untrustAuthorities() else {
            log("Uninstall cancelled")
            return
        }
        // Stop screening first so the extension cannot mint a fresh CA after it is removed.
        await removeConfiguration()
        let strandedKey = removeStoredCA()
        await deactivate()
        try? await SMAppService.mainApp.unregister()
        if let strandedKey { trustStep = .failed(strandedKey) }

        let failed = [extensionStep, screeningStep, trustStep].contains(where: \.isFailed)
        removed = !failed
        log(failed ? "Uninstall finished with errors" : "Uninstall complete")
        guard removed else { return }

        do {
            try FileManager.default.trashItem(at: Bundle.main.bundleURL, resultingItemURL: nil)
        } catch {
            log("Could not move the app to the Trash: \(error.localizedDescription)")
        }
        let alert = NSAlert()
        alert.messageText = "Firewall is uninstalled"
        alert.informativeText = "Reboot to finish removing the extension."
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
        NSApp.terminate(nil)
    }

    /// Restarting the tunnel rebuilds the provider, which is what makes it re-read the config.
    func restart() async {
        operations += 1
        defer { operations -= 1 }
        guard await stage(\.screeningStep, running: "Restarting screening", work: restartScreening) else { return }
        // A restart can mint a new CA when the screened hosts change.
        _ = await stage(\.trustStep, running: "Waiting for the extension's CA", work: trustCertificateAuthority)
    }

    func setEnabled(_ enabled: Bool) async {
        operations += 1
        defer { operations -= 1 }
        if enabled {
            _ = await stage(\.screeningStep, running: "Starting screening", work: startScreening)
        } else {
            _ = await stage(\.screeningStep, running: "Stopping screening", work: stopScreening)
        }
    }

    func openApprovalSettings() {
        var pane = "x-apple.systempreferences:com.apple.preference.security"
        if #available(macOS 15, *) {
            pane = "x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier=com.apple.system_extension.network_extension"
        }
        if let url = URL(string: pane) { NSWorkspace.shared.open(url) }
    }

    /// Trusting changes the config for every user, so it takes an admin.
    func allow(_ package: BlockedPackage, _ allowance: Allowance) async {
        guard package.trustable else { return }
        if allowance == .always, !AdminAuthorization.confirm() {
            log("Trust cancelled for \(package.label)")
            return
        }
        do {
            let reply = try await providerMessage("\(allowance == .once ? "allow-once" : "allow") \(package.id)")
            guard reply == "ok" || reply == "late" else { throw FirewallError.extensionRefused(reply) }
            blocked.removeAll { $0 == package }
            log("Allowed \(package.label) (\(package.eco)) \(allowance)")
            if reply == "late" { BlockAlert.late(package, allowance) }
        } catch {
            log("Could not allow \(package.label): \(error.localizedDescription)")
        }
    }

    func allowNewPackages() async {
        do {
            let reply = try await providerMessage("allow-window")
            guard reply == "ok" else { throw FirewallError.extensionRefused(reply) }
            log("Allowed new packages for a minute")
        } catch {
            log("Could not allow new packages: \(error.localizedDescription)")
        }
    }

    func settings() async -> ShownSettings? {
        guard let reply = try? await providerMessage("settings"),
              let shown = try? JSONDecoder().decode(ShownSettings.self, from: Data(reply.utf8)) else { return nil }
        signedIn = shown.signed_in
        return shown
    }

    /// The settings apply to every user of the Mac, so saving them takes an admin.
    func save(_ settings: FirewallSettings, signIn: Bool = false) async {
        guard AdminAuthorization.confirm() else { return }
        do {
            let json = String(decoding: try JSONEncoder().encode(settings), as: UTF8.self)
            let reply = try await providerMessage("settings \(json)")
            // A new server needs a new sign-in.
            guard reply == "ok" || reply == "sign-in" else { throw FirewallError.extensionRefused(reply) }
            log("Saved the settings")
            await restart()
            if reply == "sign-in" || signIn { await startSignIn() }
        } catch {
            log("Could not save the settings: \(error.localizedDescription)")
        }
    }

    func signOut() async {
        guard AdminAuthorization.confirm() else { return }
        do {
            let reply = try await providerMessage("sign-out")
            guard reply == "ok" else { throw FirewallError.extensionRefused(reply) }
            log("Signed out")
            await restart()
        } catch {
            log("Could not sign out: \(error.localizedDescription)")
        }
    }

    /// Asks once for each expiry; Settings keeps offering the sign-in.
    private func watchSignIn() async {
        var asked = false
        while true {
            let expired = screening ? await settings()?.expired ?? false : false
            if expired && !asked && SignInAlert.confirm() && AdminAuthorization.confirm() { await startSignIn() }
            asked = expired
            try? await Task.sleep(for: .seconds(60))
        }
    }

    private func startSignIn() async {
        defer { signInCode = nil }
        do {
            // Tells the organization's admins which device reported a block.
            let defaults = UserDefaults.standard
            let deviceID = defaults.string(forKey: "deviceID") ?? UUID().uuidString
            defaults.set(deviceID, forKey: "deviceID")
            let deviceName = (Host.current().localizedName ?? "Mac").prefix(80)
            var reply = try await providerMessage("sign-in \(deviceID) \(deviceName)")
            let parts = reply.split(separator: " ")
            guard reply.hasPrefix("https://"), parts.count == 2, let page = URL(string: String(parts[0])) else {
                throw FirewallError.extensionRefused(reply)
            }
            signInCode = String(parts[1])
            NSWorkspace.shared.open(page)
            reply = "pending"
            while reply == "pending" {
                try await Task.sleep(nanoseconds: 2_000_000_000)
                reply = try await providerMessage("signed-in")
            }
            guard reply.hasPrefix("choose ") else { throw FirewallError.extensionRefused(reply) }
            let organizations = try JSONDecoder().decode([Organization].self, from: Data(reply.dropFirst(7).utf8))
            if organizations.count == 1 {
                await signIn(to: organizations[0])
            } else {
                NSApp.activate(ignoringOtherApps: true)
                signInOrganizations = organizations
            }
        } catch {
            log("Could not sign in to Strix: \(error.localizedDescription)")
        }
    }

    func signIn(to organization: Organization) async {
        signInOrganizations = nil
        do {
            let reply = try await providerMessage("choose \(organization.id)")
            guard reply == "ok" else { throw FirewallError.extensionRefused(reply) }
            log("Signed in to \(organization.name)")
            await restart()
        } catch {
            log("Could not sign in to Strix: \(error.localizedDescription)")
        }
    }

    /// The extension cannot message the app, so the app asks it for blocks.
    private func watchBlocks() async {
        while true {
            if screening, let reply = try? await providerMessage("blocks"),
               let packages = try? JSONDecoder().decode([BlockedPackage].self, from: Data(reply.utf8)) {
                for package in packages where !blocked.contains(package) {
                    // Allowing one package lets the rest of its install through.
                    if (try? await providerMessage("released \(package.id)")) == "true" { continue }
                    blocked.append(package)
                    if let allowance = BlockAlert.show(package) { await allow(package, allowance) }
                }
                if blocked.count > 10 { blocked.removeFirst(blocked.count - 10) }
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
    }

    /// Asks once for each new version; the menu keeps offering it.
    private func watchUpdates() async {
        while true {
            if let version = await Updates.available(), version != update {
                update = version
                Updates.prompt(version)
            }
            try? await Task.sleep(for: Updates.checkInterval)
        }
    }

    func checkForUpdates() async {
        if let version = await Updates.available() {
            update = version
            Updates.prompt(version)
        } else {
            Updates.reportNone()
        }
    }

    private func stage(_ step: ReferenceWritableKeyPath<FirewallModel, StepStatus>,
                       running: String,
                       work: @MainActor () async throws -> String) async -> Bool {
        self[keyPath: step] = .running(running)
        do {
            let done = try await work()
            self[keyPath: step] = .done(done)
            log(done)
            return true
        } catch {
            self[keyPath: step] = .failed(error.localizedDescription)
            log(error.localizedDescription)
            return false
        }
    }

    private func removeConfiguration() async {
        screeningStep = .running("Stopping screening")
        do {
            guard let manager = try await loadManager() else {
                log("No network configuration to remove")
                screeningStep = .pending
                return
            }
            manager.connection.stopVPNTunnel()
            manager.isEnabled = false
            try await manager.removeFromPreferences()
            log("Network configuration removed")
            screeningStep = .pending
        } catch {
            screeningStep = .failed(error.localizedDescription)
            log("Config removal failed: \(error.localizedDescription)")
        }
        watched = nil
        screening = false
    }

    private func deactivate() async {
        extensionStep = .running("Deactivating the system extension")
        do {
            try await submit(.deactivationRequest(
                forExtensionWithIdentifier: FirewallIDs.extensionBundleID, queue: .main))
            extensionStep = .pending
            log("System extension deactivated, macOS finishes removing it on the next reboot")
        } catch OSSystemExtensionError.extensionNotFound {
            extensionStep = .pending
            log("No system extension to deactivate")
        } catch {
            extensionStep = .failed(error.localizedDescription)
            log("Deactivation failed: \(error.localizedDescription)")
        }
    }

    private func untrustAuthorities() async -> Bool {
        trustStep = .running("Removing certificate trust")
        let authorities = TrustStore.trustedAuthorities(commonName: FirewallIDs.caCommonName)
        guard !authorities.isEmpty else {
            log("No trusted Firewall certificate authorities found")
            trustStep = .pending
            return true
        }

        // Live CA last, so a cancelled prompt leaves screening working.
        let pem = try? await providerMessage("ca")
        let live = pem.flatMap { try? TrustStore.certificate(pem: $0) }.map(TrustStore.fingerprint)
        let stale = authorities.filter { TrustStore.fingerprint($0) != live }
        let current = authorities.filter { TrustStore.fingerprint($0) == live }
        for authority in stale + current {
            do {
                try TrustStore.untrust(authority)
                log("Trust removed for \(TrustStore.fingerprint(authority))")
            } catch {
                trustStep = .failed(error.localizedDescription)
                log("Untrust failed: \(error.localizedDescription)")
                return false
            }
        }
        trustStep = .pending
        return true
    }

    /// The extension wrote these as root, so the bundled firewall-uninstall removes them behind an admin prompt; returns what to report if it failed.
    private func removeStoredCA() -> String? {
        let uninstaller = Bundle.main.path(forAuxiliaryExecutable: "firewall-uninstall") ?? ""
        let script = "do shell script quoted form of \"\(uninstaller)\" with administrator privileges"
        var error: NSDictionary?
        NSAppleScript(source: script)?.executeAndReturnError(&error)
        if let error {
            log("Could not remove the CA: \(error[NSAppleScript.errorMessage] ?? error)")
            return "The CA private key is still in the System keychain"
        }
        log("Removed the CA, its exported copy and the env agent")
        return nil
    }

    // MARK: - System extension

    private func submit(_ request: OSSystemExtensionRequest) async throws {
        request.delegate = self
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            pendingRequest = (request, continuation)
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    /// Callbacks for an abandoned request can still arrive, so only the pending one is finished.
    private func finishRequest(_ request: OSSystemExtensionRequest, _ result: Result<Void, Error>) {
        guard let pending = pendingRequest, pending.request === request else { return }
        pendingRequest = nil
        awaitingApproval = false
        NSApp.activate(ignoringOtherApps: true)
        pending.continuation.resume(with: result)
    }

    // MARK: - Network extension

    private func loadManager() async throws -> NETransparentProxyManager? {
        try await NETransparentProxyManager.loadAllFromPreferences().first
    }

    private func startScreening() async throws -> String {
        let manager = try await loadManager() ?? NETransparentProxyManager()

        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = FirewallIDs.extensionBundleID
        configuration.serverAddress = "127.0.0.1"

        manager.protocolConfiguration = configuration
        manager.localizedDescription = "Firewall"
        manager.isEnabled = true

        try await manager.saveToPreferences()
        // NE hands back a stale object after a save; reloading is required before start.
        try await manager.loadFromPreferences()
        watched = manager

        screeningStep = .running("Starting the extension")
        try manager.connection.startVPNTunnel()
        guard try await wait(for: .connected, on: manager.connection) else {
            do {
                try await manager.connection.fetchLastDisconnectError()
            } catch {
                throw FirewallError.extensionStopped(error.localizedDescription)
            }
            throw FirewallError.screeningDidNotStart(manager.connection.status)
        }
        return "Screening package installation"
    }

    private func restartScreening() async throws -> String {
        guard let manager = try await loadManager() else {
            throw FirewallError.extensionUnavailable
        }
        manager.connection.stopVPNTunnel()
        _ = try await wait(for: .disconnected, on: manager.connection)
        return try await startScreening()
    }

    private func stopScreening() async throws -> String {
        guard let manager = try await loadManager() else { throw FirewallError.extensionUnavailable }
        manager.isEnabled = false
        try await manager.saveToPreferences()
        manager.connection.stopVPNTunnel()
        _ = try await wait(for: .disconnected, on: manager.connection)
        return "Screening disabled"
    }

    /// Gives up early once a start has failed, which shows as connecting then disconnected.
    private func wait(for status: NEVPNStatus, on connection: NEVPNConnection) async throws -> Bool {
        var connecting = false
        for _ in 0 ..< 60 {
            if connection.status == status { return true }
            if connection.status == .connecting { connecting = true }
            if connecting && connection.status == .disconnected { return false }
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        return false
    }

    // MARK: - Certificate

    private func trustCertificateAuthority() async throws -> String {
        let pem = try await awaitCertificate()
        let certificate = try TrustStore.certificate(pem: pem)
        if !TrustStore.isTrusted(certificate) {
            trustStep = .running("Requesting authorization")
            try TrustStore.trust(certificate)
        }
        let fingerprint = TrustStore.fingerprint(certificate)
        // A stale root of the same name makes TLS clients that pick an issuer by name fail intermittently.
        for authority in TrustStore.trustedAuthorities(commonName: FirewallIDs.caCommonName)
        where TrustStore.fingerprint(authority) != fingerprint {
            try TrustStore.untrust(authority)
            log("Trust removed for stale \(TrustStore.fingerprint(authority))")
        }
        return fingerprint
    }

    /// NE can report the connection up a moment before the provider answers messages.
    private func awaitCertificate() async throws -> String {
        for _ in 0 ..< 59 {
            if let pem = try? await providerMessage("ca") { return pem }
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        return try await providerMessage("ca")
    }

    private func providerMessage(_ message: String) async throws -> String {
        guard let session = watched?.connection as? NETunnelProviderSession else {
            throw FirewallError.extensionUnavailable
        }
        return try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(Data(message.utf8)) { response in
                    guard let response, let reply = String(data: response, encoding: .utf8) else {
                        continuation.resume(throwing: FirewallError.extensionUnavailable)
                        return
                    }
                    continuation.resume(returning: reply)
                }
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    private func log(_ line: String) {
        logger.info("\(line, privacy: .public)")
    }
}

extension FirewallModel: OSSystemExtensionRequestDelegate {
    nonisolated func request(_ request: OSSystemExtensionRequest,
                             actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension replacement: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            // macOS shows its own alert that opens System Settings; this says what to do there.
            var instruction = "In System Settings › Privacy & Security, click Allow for StrixFirewall"
            if #available(macOS 15, *) {
                instruction = "In System Settings › General › Login Items & Extensions, click Network Extensions and turn on StrixFirewall"
            }
            extensionStep = .needsAction(instruction)
            awaitingApproval = true
            log("Waiting for user approval")
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest,
                             didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            if result == .willCompleteAfterReboot {
                log("Extension will finish installing after a reboot")
            }
            finishRequest(request, .success(()))
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in finishRequest(request, .failure(error)) }
    }
}

private extension NEVPNStatus {
    var label: String {
        switch self {
        case .invalid: return "not configured"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reconnecting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown"
        }
    }
}
