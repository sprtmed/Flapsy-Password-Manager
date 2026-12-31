import XCTest
import CryptoKit

@MainActor
final class BreachTests: XCTestCase {
    nonisolated static func hash(_ password: String) -> String {
        Insecure.SHA1.hash(data: Data(password.utf8)).map { String(format: "%02X", $0) }.joined()
    }

    // Include a full set of zero-count padding rows in successful replies.
    nonisolated private static let padding = (0..<799).map { index in
        let hex = String(index, radix: 16, uppercase: true)
        return String(repeating: "0", count: 35 - hex.count) + hex + ":0\r\n"
    }.joined()

    nonisolated static func reply(_ request: URLRequest, body: String, status: Int = 200,
                                  padded: Bool = true) throws -> (Data, URLResponse) {
        let url = try XCTUnwrap(request.url)
        let content = (padded && status == 200 ? padding : "") + body
        return (Data(content.utf8), try XCTUnwrap(HTTPURLResponse(url: url, statusCode: status,
                                                              httpVersion: "HTTP/1.1", headerFields: nil)))
    }

    func testRangeRequestDoesNotContainPasswordAndHandlesPadding() async throws {
        let word = "local synthetic entry 786!"
        let digest = Self.hash(word)
        let actual = await HIBPService.checkPassword(word) { request in
            XCTAssertEqual(request.url?.absoluteString, "https://api.pwnedpasswords.com/range/\(digest.prefix(5))")
            XCTAssertEqual(request.httpMethod, "GET")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Add-Padding"), "true")
            XCTAssertNil(request.httpBody)
            return try Self.reply(request, body: "\(String(repeating: "A", count: 35)):0\r\n\(digest.dropFirst(5)):17\r\n")
        }
        XCTAssertEqual(actual, 17)
        let padded = await HIBPService.checkPassword(word) {
            try Self.reply($0, body: "\(digest.dropFirst(5)):0\n")
        }
        XCTAssertEqual(padded, 0)
    }

    func testPaddedRangesRejectTruncationAndMalformedCountsWithoutAnUpperRowLimit() async throws {
        let word = "local synthetic entry 786!"
        let suffix = Self.hash(word).dropFirst(5)
        let short = await HIBPService.checkPassword(word) {
            try Self.reply($0, body: "\(String(repeating: "A", count: 35)):42\r\n", padded: false)
        }
        XCTAssertNil(short)
        for invalid in ["+1", " 2", "-0", ""] {
            let result = await HIBPService.checkPassword(word) {
                try Self.reply($0, body: "\(suffix):\(invalid)\n")
            }
            XCTAssertNil(result)
        }
        let large = await HIBPService.checkPassword(word) {
            try Self.reply($0, body: Self.padding + "\(suffix):3\r\n")
        }
        XCTAssertEqual(large, 3)
    }

    func testDisabledAndFailedChecksCannotReportAllClear() async throws {
        let f = try TestVault()
        try await f.create()
        let login = TestVault.login()
        f.model.items = [login]
        f.model.breachTransport = { _ in
            XCTFail("No network calls while disabled")
            throw URLError(.notConnectedToInternet)
        }
        f.model.runBreachCheck()
        XCTAssertEqual(f.model.breachStatus, .disabled)
        XCTAssertFalse(f.model.mayShowAllClear)
        f.settings.breachCheckEnabled = true
        for transport: HIBPService.Transport in [
            { _ in throw URLError(.notConnectedToInternet) },
            { try Self.reply($0, body: "temporarily unavailable", status: 503) },
            { try Self.reply($0, body: "<html>error</html>") },
            { try Self.reply($0, body: "") }
        ] {
            f.model.breachTransport = transport
            f.model.runBreachCheck()
            XCTAssertFalse(f.model.mayShowAllClear)
            try await eventually { f.model.breachStatus != .checking }
            XCTAssertEqual(f.model.breachStatus, .failed(1))
            XCTAssertNil(f.model.lastBreachCheckDate)
            XCTAssertFalse(f.model.mayShowAllClear)
        }
        f.model.breachTransport = { try Self.reply($0, body: "\(String(repeating: "A", count: 35)):1\n") }
        f.model.runBreachCheck()
        try await eventually { f.model.breachStatus == .complete(1) }
        XCTAssertTrue(f.model.mayShowAllClear)
        f.model.items[0].password = "changed test phrase 98!"
        XCTAssertEqual(f.model.breachStatus, .pending)
        XCTAssertFalse(f.model.mayShowAllClear)
    }

    func testPartialScanPreservesEarlierWarningsAndDates() async throws {
        let f = try TestVault()
        try await f.create()
        let known = TestVault.login()
        let other = TestVault.login(url: "https://other.example.test", password: "A separate fixture 211!")
        let digest = Self.hash(try XCTUnwrap(known.password))
        f.model.items = [known, other]
        f.settings.breachCheckEnabled = true
        f.model.breachTransport = { request in
            let hit = request.url?.lastPathComponent == String(digest.prefix(5))
            return try Self.reply(request, body: "\(digest.dropFirst(5)):\(hit ? 2 : 0)\r\n")
        }
        f.model.runBreachCheck()
        try await eventually { f.model.breachStatus == .complete(2) }
        let date = try XCTUnwrap(f.model.breachCheckedAt[known.id])
        let completeDate = try XCTUnwrap(f.model.lastBreachCheckDate)
        XCTAssertEqual(f.model.compromisedItemIDs, [known.id])
        f.model.breachTransport = { request in
            if request.url?.lastPathComponent == String(digest.prefix(5)) { throw URLError(.timedOut) }
            return try Self.reply(request, body: "\(digest.dropFirst(5)):0\n")
        }
        f.model.runBreachCheck()
        try await eventually { f.model.breachStatus != .checking }
        XCTAssertEqual(f.model.breachStatus, .partial(checked: 1, total: 2))
        XCTAssertEqual(f.model.breachCheckedAt[known.id], date)
        XCTAssertEqual(f.model.lastBreachCheckDate, completeDate)
        XCTAssertEqual(f.model.breachOccurrences[known.id], 2)
        XCTAssertFalse(f.model.mayShowAllClear)
        f.model.items[0].password = "updated test credential"
        XCTAssertTrue(f.model.compromisedItemIDs.isEmpty)
    }

    func testLockDiscardsPendingLookupAndClearsCachedWarnings() async throws {
        let f = try TestVault()
        try await f.create()
        f.settings.breachCheckEnabled = true
        f.model.items = [TestVault.login()]
        f.model.breachTransport = { request in
            try? await Task.sleep(nanoseconds: 80_000_000)
            return try Self.reply(request, body: "\(String(repeating: "A", count: 35)):0\n")
        }
        f.model.runBreachCheck()
        f.model.lock()
        try await Task.sleep(nanoseconds: 120_000_000)
        XCTAssertTrue(f.model.breachOccurrences.isEmpty && f.model.breachCheckedAt.isEmpty)
        XCTAssertEqual(f.model.breachStatus, .disabled)
        XCTAssertNil(f.model.lastBreachCheckDate)
    }

    func testEquivalentTextWithNewBytesRequiresFreshRangeCheck() async throws {
        let f = try TestVault()
        try await f.create()
        f.settings.breachCheckEnabled = true
        f.model.items = [TestVault.login(password: "example with \u{e9}")]
        f.model.breachTransport = { try Self.reply($0, body: "\(String(repeating: "A", count: 35)):0\n") }
        f.model.runBreachCheck()
        try await eventually { f.model.breachStatus == .complete(1) }
        f.model.items[0].password = "example with e\u{301}"
        XCTAssertEqual(f.model.breachStatus, .pending)
        XCTAssertTrue(f.model.breachCheckedAt.isEmpty)
    }

    func testNetworkLabelMatrix() {
        let prefs = SettingsViewModel(saveUpdatePreference: { _ in })
        for (updates, breach, description) in [
            (false, false, "Off"), (true, false, "GitHub updates only"),
            (false, true, "HIBP prefixes only"), (true, true, "GitHub + HIBP prefixes")
        ] {
            prefs.checkForUpdates = updates
            prefs.breachCheckEnabled = breach
            XCTAssertEqual(prefs.networkDescription, description)
        }
    }
}
