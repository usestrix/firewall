import AppKit
import Foundation

/// Signs in through the browser and returns an API key that can only read firewall settings and report blocks.
enum StrixLogin {
    private struct Start: Decodable {
        let deviceCode: String
        let verificationUriComplete: URL
        let expiresIn: Double
        let interval: Double
    }

    private struct Poll: Decodable {
        let apiToken: String?
        let error: String?
        let detail: String?
    }

    static func token(api: String) async throws -> String {
        let start: Start = try await post("\(api)/cli/login", [:])
        NSWorkspace.shared.open(start.verificationUriComplete)
        let deadline = Date().addingTimeInterval(start.expiresIn)
        var interval = start.interval
        while Date() < deadline {
            try await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
            let poll: Poll = try await post("\(api)/cli/login/poll",
                                            ["device_code": start.deviceCode, "scope_profile": "firewall"])
            if let token = poll.apiToken { return token }
            switch poll.error {
            case "authorization_pending": continue
            case "slow_down": interval += 5
            default: throw FirewallError.signInFailed(poll.detail ?? poll.error ?? "Strix did not return a key")
            }
        }
        throw FirewallError.signInFailed("Nobody approved the sign-in in time")
    }

    private static func post<Reply: Decodable>(_ url: String, _ body: [String: String]) async throws -> Reply {
        guard let url = URL(string: url) else { throw URLError(.badURL) }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        let (data, _) = try await URLSession.shared.data(for: request)
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(Reply.self, from: data)
    }
}
