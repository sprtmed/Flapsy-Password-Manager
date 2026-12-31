import Foundation
import CryptoKit

enum BreachStatus: Equatable {
    case disabled, pending, checking, empty
    case complete(Int)
    case partial(checked: Int, total: Int)
    case failed(Int)

    var message: String {
        switch self {
        case .disabled: return "Breach detection is off."
        case .pending: return "Passwords changed. Run a new breach check."
        case .checking: return "Checking passwords…"
        case .empty: return "No login passwords to check."
        case .complete(let total): return "Breach check complete · \(total) of \(total) checked"
        case .partial(let checked, let total): return "Incomplete · \(checked) of \(total) checked. Previous warnings retained."
        case .failed(let total): return "Check failed · 0 of \(total) checked. Previous warnings retained."
        }
    }

    var complete: Bool {
        if case .complete = self { return true }
        return false
    }
}

enum HIBPService {
    typealias Transport = (URLRequest) async throws -> (Data, URLResponse)

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                        completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
    }()

    static func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        try await session.data(for: request)
    }

    /// nil means unknown. Only a well-formed range response can count as checked.
    static func checkPassword(_ password: String, transport: Transport = send) async -> Int? {
        guard !password.isEmpty, !Task.isCancelled else { return nil }
        // SHA-1 is the HIBP range protocol. Only its first five hex digits leave the device.
        let hash = Insecure.SHA1.hash(data: Data(password.utf8)).map { String(format: "%02X", $0) }.joined()
        let suffix = hash.dropFirst(5)
        guard let url = URL(string: "https://api.pwnedpasswords.com/range/\(hash.prefix(5))") else { return nil }
        var request = URLRequest(url: url)
        request.setValue("Flapsy-Password-Manager", forHTTPHeaderField: "User-Agent")
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.timeoutInterval = 10
        do {
            let (data, response) = try await transport(request)
            guard !Task.isCancelled, let http = response as? HTTPURLResponse, http.statusCode == 200,
                  http.url == url, let body = String(data: data, encoding: .utf8) else { return nil }
            let lines = body.split(whereSeparator: \.isNewline)
            // We always request padding. A short HTTP 200 response may end
            // on a valid line boundary but still omit the matching suffix.
            // HIBP documents a minimum of 800 rows for padded ranges. Do
            // not cap the number of rows as the underlying corpus grows.
            guard lines.count >= 800 else { return nil }
            var matches = 0
            for line in lines {
                let parts = line.split(separator: ":", omittingEmptySubsequences: false)
                guard parts.count == 2, parts[0].utf8.count == 35,
                      parts[0].allSatisfy({ $0.isASCII && $0.isHexDigit }),
                      parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
                      let count = Int(parts[1]), count >= 0 else { return nil }
                if parts[0].uppercased() == suffix { matches = max(matches, count) }
            }
            return matches
        } catch {
            // URL errors can contain the prefix. Never log the request or the exception.
            return nil
        }
    }

    /// Successful queries, including zeros, keyed by login. Missing IDs are unknown.
    static func checkVault(items: [(id: UUID, password: String)], transport: @escaping Transport) async -> [UUID: Int] {
        await withTaskGroup(of: (UUID, Int?).self) { group in
            var counts: [UUID: Int] = [:]
            var pending = 0
            for item in items {
                if pending >= 3, let (id, count) = await group.next() {
                    counts[id] = count
                    pending -= 1
                }
                guard !Task.isCancelled else { break }
                group.addTask { (item.id, await checkPassword(item.password, transport: transport)) }
                pending += 1
            }
            for await (id, count) in group { counts[id] = count }
            return counts
        }
    }
}
