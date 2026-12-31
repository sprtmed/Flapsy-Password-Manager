import Foundation

/// Checks the public release feed only. Downloads and installation remain
/// explicit user actions, and the download link is never taken from the feed.
@MainActor
final class UpdateCheckService: ObservableObject {
    enum Status: Equatable {
        case idle, checking, upToDate, available, failed
        case limited(until: Date)
    }

    typealias Transport = @MainActor (URLRequest) async throws -> (Data, URLResponse)
    nonisolated static let downloadURL = URL(string: "https://github.com/sprtmed/Flapsy-Password-Manager/releases/latest")!
    private static let endpoint = URL(string: "https://api.github.com/repos/sprtmed/Flapsy-Password-Manager/releases/latest")!
    private nonisolated static let enabledKey = "com.knox.checkForUpdates"
    private static let regularInterval: TimeInterval = 6 * 60 * 60
    private static let refreshInterval: TimeInterval = 15 * 60

    // Available before the vault is unlocked. Existing opt-outs survive upgrades.
    nonisolated static var isEnabled: Bool {
        get {
            UserDefaults.standard.object(forKey: enabledKey) == nil ||
                UserDefaults.standard.bool(forKey: enabledKey)
        }
        set { UserDefaults.standard.set(newValue, forKey: enabledKey) }
    }

    let currentVersion: String
    @Published private(set) var status = Status.idle
    @Published private(set) var latestVersion: String?
    var updateAvailable: Bool { latestVersion != nil }
    private(set) var automatic = false
    private(set) var timer: Timer?
    private let now: () -> Date
    private let transport: Transport
    private var lastAttempt: Date?
    private var activeID: UUID?
    private var request: Task<Void, Never>?
    private var manual = false

    init(currentVersion: String = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0",
         now: @escaping () -> Date = Date.init, transport: Transport? = nil) {
        self.currentVersion = currentVersion
        self.now = now
        self.transport = transport ?? { try await ReleaseFeed.session.data(for: $0) }
    }

    deinit {
        timer?.invalidate()
        request?.cancel()
    }

    func setAutomaticChecks(_ enabled: Bool) {
        guard enabled != automatic else { return }
        automatic = enabled
        if enabled {
            refreshIfDue()
        } else {
            timer?.invalidate()
            timer = nil
            if !manual { cancelRequest() }
        }
    }

    /// Called on window open and wake. Frequent shortcut use never polls
    /// GitHub on every key press. The timer also works without opening a window.
    func refreshIfDue() {
        guard automatic, activeID == nil else { return }
        if let lastAttempt {
            let elapsed = now().timeIntervalSince(lastAttempt)
            if elapsed >= 0 && elapsed < Self.refreshInterval {
                schedule()
                return
            }
        }
        begin(manual: false)
    }

    /// A one-time manual request is independent of the automatic switch.
    func checkNow() { begin(manual: true) }

    func stop() {
        automatic = false
        timer?.invalidate()
        timer = nil
        cancelRequest()
    }

    private func cancelRequest() {
        guard activeID != nil else { return }
        activeID = nil
        request?.cancel()
        request = nil
        lastAttempt = nil
        status = updateAvailable ? .available : .idle
    }

    private func schedule() {
        timer?.invalidate()
        timer = nil
        guard automatic, let lastAttempt, activeID == nil else { return }
        let next: Date
        if case .limited(let until) = status {
            next = until
        } else {
            next = lastAttempt.addingTimeInterval(status == .failed ? Self.refreshInterval : Self.regularInterval)
        }
        let nextTimer = Timer(timeInterval: max(1, next.timeIntervalSince(now())), repeats: false) { [weak self] _ in
            Task { @MainActor in self?.refreshIfDue() }
        }
        nextTimer.tolerance = 30
        timer = nextTimer
        RunLoop.main.add(nextTimer, forMode: .common)
    }

    private func begin(manual: Bool) {
        guard activeID == nil else { return }
        if case .limited(let until) = status, until > now() {
            schedule()
            return
        }
        timer?.invalidate()
        timer = nil
        let id = UUID()
        activeID = id
        self.manual = manual
        status = .checking
        var check = URLRequest(url: Self.endpoint, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        check.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        check.setValue("Flapsy-Password-Manager", forHTTPHeaderField: "User-Agent")
        check.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        request = Task { [weak self, transport] in
            guard !Task.isCancelled, self?.activeID == id else { return }
            let response = try? await transport(check)
            guard !Task.isCancelled, let self, self.activeID == id else { return }
            self.activeID = nil
            self.request = nil
            self.lastAttempt = self.now()
            self.process(response)
            self.schedule()
        }
    }

    private func process(_ response: (Data, URLResponse)?) {
        guard let (data, reply) = response, let http = reply as? HTTPURLResponse,
              http.url == Self.endpoint else { status = .failed; return }
        if http.statusCode == 403 || http.statusCode == 429 {
            // Observe GitHub's retry deadline for manual and automatic checks.
            let date = now()
            let retry = http.value(forHTTPHeaderField: "Retry-After").flatMap(Int.init)
            let reset = http.value(forHTTPHeaderField: "X-RateLimit-Reset").flatMap(Int.init)
            var until = date.addingTimeInterval(Self.refreshInterval)
            if let retry, retry > 0 { until = max(until, date.addingTimeInterval(Double(retry))) }
            if http.value(forHTTPHeaderField: "X-RateLimit-Remaining") == "0", let reset {
                until = max(until, Date(timeIntervalSince1970: Double(reset)))
            }
            status = .limited(until: until)
            return
        }

        struct Release: Decodable { let tag_name: String; let draft: Bool; let prerelease: Bool }
        guard http.statusCode == 200, data.count <= 1_048_576,
              let release = try? JSONDecoder().decode(Release.self, from: data),
              !release.draft, !release.prerelease else { status = .failed; return }
        let tag = release.tag_name
        let remote = tag.hasPrefix("v") ? String(tag.dropFirst()) : tag
        guard let offered = Self.components(remote), let installed = Self.components(currentVersion) else {
            status = .failed
            return
        }
        // A failed refresh never hides an update we already confirmed.
        latestVersion = installed.lexicographicallyPrecedes(offered) ? remote : nil
        status = updateAvailable ? .available : .upToDate
    }

    private static func components(_ version: String) -> [Int]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        guard (2...3).contains(parts.count) else { return nil }
        var values: [Int] = []
        for part in parts {
            guard (1...8).contains(part.utf8.count), part.utf8.allSatisfy({ (48...57).contains($0) }),
                  let number = Int(part) else { return nil }
            values.append(number)
        }
        if values.count == 2 { values.append(0) }
        return values
    }
}

private final class ReleaseFeed: NSObject, URLSessionTaskDelegate {
    static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        return URLSession(configuration: config, delegate: ReleaseFeed(), delegateQueue: nil)
    }()

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
