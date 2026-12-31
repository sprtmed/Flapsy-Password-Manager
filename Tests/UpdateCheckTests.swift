import XCTest

@MainActor
final class UpdateCheckTests: XCTestCase {
    final class Feed {
        var clock = Date(timeIntervalSince1970: 1_800_000_000)
        var calls: [URLRequest] = []
        var body = #"{"tag_name":"v2.7.2","draft":false,"prerelease":false}"#
        var status = 200
        var headers: [String: String] = [:]
        var offline = false
        var moved = false

        @MainActor func service(_ version: String = "2.7.1") -> UpdateCheckService {
            UpdateCheckService(currentVersion: version, now: { self.clock }) { request in
                self.calls.append(request)
                if self.offline { throw URLError(.notConnectedToInternet) }
                let url = try XCTUnwrap(self.moved ? URL(string: "https://example.test/other") : request.url)
                let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: self.status,
                                                            httpVersion: nil, headerFields: self.headers))
                return (Data(self.body.utf8), response)
            }
        }
    }

    private func settle(_ service: UpdateCheckService) async throws {
        try await eventually(timeout: 3) { service.status != .checking }
    }

    func testLaunchAndReopenRespectOptOutAndManualCheckIsOneOff() async throws {
        let f = Feed()
        let service = f.service()
        service.setAutomaticChecks(false)
        service.refreshIfDue()
        XCTAssertTrue(f.calls.isEmpty)
        XCTAssertNil(service.timer)
        service.checkNow()
        XCTAssertEqual(service.status, .checking)
        service.checkNow()
        try await settle(service)
        XCTAssertEqual(f.calls.count, 1)
        XCTAssertTrue(service.updateAvailable)
        XCTAssertEqual(service.latestVersion, "2.7.2")
        XCTAssertEqual(service.status, .available)
        XCTAssertFalse(service.automatic)
        XCTAssertNil(service.timer)
        f.clock.addTimeInterval(86_400)
        service.refreshIfDue()
        XCTAssertEqual(f.calls.count, 1)
        let request = try XCTUnwrap(f.calls.first)
        XCTAssertEqual(request.url?.absoluteString, "https://api.github.com/repos/sprtmed/Flapsy-Password-Manager/releases/latest")
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.cachePolicy, .reloadIgnoringLocalCacheData)
        XCTAssertEqual(request.timeoutInterval, 10)
        XCTAssertNil(request.httpBody)
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
        XCTAssertNil(request.value(forHTTPHeaderField: "Cookie"))
    }

    func testLongRunningAppFindsNewReleaseOnReopeningAndTimer() async throws {
        let f = Feed()
        let service = f.service()
        defer { service.stop() }
        f.body = #"{"tag_name":"v2.7.1","draft":false,"prerelease":false}"#
        service.setAutomaticChecks(true)
        service.setAutomaticChecks(true)
        service.refreshIfDue()
        try await settle(service)
        XCTAssertEqual(f.calls.count, 1)
        XCTAssertEqual(service.status, .upToDate)
        XCTAssertFalse(service.updateAvailable)
        let initialTimer = try XCTUnwrap(service.timer)
        XCTAssertTrue(initialTimer.isValid)
        XCTAssertEqual(initialTimer.fireDate.timeIntervalSinceNow, 21_600, accuracy: 3)
        f.body = #"{"tag_name":"v2.7.2","draft":false,"prerelease":false}"#
        f.clock.addTimeInterval(899)
        for _ in 0..<4 { service.refreshIfDue() }
        XCTAssertEqual(f.calls.count, 1)
        f.clock.addTimeInterval(1)
        service.refreshIfDue()
        service.refreshIfDue()
        try await settle(service)
        XCTAssertEqual(service.latestVersion, "2.7.2")
        XCTAssertEqual(f.calls.count, 2)
        XCTAssertFalse(initialTimer.isValid)
        f.clock.addTimeInterval(6 * 3600)
        f.body = #"{"tag_name":"v2.7.10","draft":false,"prerelease":false}"#
        let timer = try XCTUnwrap(service.timer)
        timer.fire()
        try await eventually(timeout: 3) { service.latestVersion == "2.7.10" }
        XCTAssertEqual(f.calls.count, 3)
        XCTAssertFalse(timer.isValid)
        let next = try XCTUnwrap(service.timer)
        service.setAutomaticChecks(false)
        XCTAssertFalse(next.isValid)
        XCTAssertNil(service.timer)
        f.clock.addTimeInterval(48 * 3600)
        service.refreshIfDue()
        XCTAssertEqual(f.calls.count, 3)
        service.setAutomaticChecks(true)
        try await settle(service)
        XCTAssertEqual(f.calls.count, 4)
    }

    func testManualCheckBypassesCooldownAndFailureDoesNotEraseKnownRelease() async throws {
        let f = Feed()
        let service = f.service()
        defer { service.stop() }
        service.setAutomaticChecks(true)
        try await settle(service)
        f.offline = true
        service.checkNow()
        try await settle(service)
        XCTAssertEqual(service.status, .failed)
        XCTAssertEqual(service.latestVersion, "2.7.2")
        XCTAssertEqual(f.calls.count, 2)
        XCTAssertEqual(try XCTUnwrap(service.timer).fireDate.timeIntervalSinceNow, 900, accuracy: 3)
        f.offline = false
        f.body = #"{"tag_name":"2.7.1","draft":false,"prerelease":false}"#
        f.clock.addTimeInterval(900)
        try XCTUnwrap(service.timer).fire()
        try await eventually(timeout: 3) { service.status == .upToDate }
        XCTAssertFalse(service.updateAvailable)
        XCTAssertEqual(f.calls.count, 3)
    }

    func testInvalidUnpublishedOrRedirectedReleasesCannotReportUpToDate() async throws {
        let f = Feed()
        let service = f.service()
        for body in [
            "", "<html>error</html>", "{}", #"{"tag_name":"v9.0.0"}"#,
            #"{"tag_name":"v9.0.0","draft":true,"prerelease":false}"#,
            #"{"tag_name":"v9.0.0","draft":false,"prerelease":true}"#,
            #"{"tag_name":"v3.0-beta.1","draft":false,"prerelease":false}"#,
            #"{"tag_name":"3..2","draft":false,"prerelease":false}"#,
            #"{"tag_name":"v999999999999999999999.0.1","draft":false,"prerelease":false}"#,
            #"{"tag_name":"v3.0.0/anything","draft":false,"prerelease":false}"#
        ] {
            f.body = body
            service.checkNow()
            try await settle(service)
            XCTAssertEqual(service.status, .failed)
            XCTAssertNil(service.latestVersion)
        }
        f.body = #"{"tag_name":"v3.0","draft":false,"prerelease":false}"#
        f.moved = true
        service.checkNow()
        try await settle(service)
        XCTAssertEqual(service.status, .failed)
        f.moved = false
        for code in [404, 500, 301, 204] {
            f.status = code
            service.checkNow()
            try await settle(service)
            XCTAssertEqual(service.status, .failed)
            XCTAssertNil(service.latestVersion)
        }
    }

    func testVersionsUseNumericOrderingIncludingTheReportedUpgrade() async throws {
        for (local, remote, newer) in [("2.6.10", "v2.7.0", true), ("2.7.0", "v2.7.1", true),
                                      ("2.7.1", "v2.7.0", false), ("2.7.1", "2.7.1", false),
                                      ("2.7.10", "v2.7.9", false), ("2.7", "v2.7.0", false),
                                      ("2.10.0", "v3.0", true)] {
            let f = Feed()
            let service = f.service(local)
            f.body = #"{"tag_name":"\#(remote)","draft":false,"prerelease":false}"#
            service.checkNow()
            try await settle(service)
            XCTAssertEqual(service.status, newer ? .available : .upToDate)
        }
    }

    func testRateLimitHonoredByManualAndAutomaticRequests() async throws {
        let f = Feed()
        let service = f.service()
        defer { service.stop() }
        f.status = 403
        f.headers = ["X-RateLimit-Remaining":"0", "X-RateLimit-Reset":"1800003600", "Retry-After":"1200"]
        service.setAutomaticChecks(true)
        try await settle(service)
        XCTAssertEqual(service.status, .limited(until: f.clock.addingTimeInterval(3600)))
        f.clock.addTimeInterval(3599)
        service.refreshIfDue()
        service.checkNow()
        XCTAssertEqual(f.calls.count, 1)
        f.clock.addTimeInterval(1)
        f.status = 429
        f.headers = ["Retry-After":"2500"]
        service.checkNow()
        try await settle(service)
        XCTAssertEqual(service.status, .limited(until: f.clock.addingTimeInterval(2500)))
        XCTAssertEqual(f.calls.count, 2)
    }

    func testOptOutAndQuitDiscardLateResponses() async throws {
        var reply: CheckedContinuation<(Data, URLResponse), Error>?
        var url: URL?
        var calls = 0
        let service = UpdateCheckService(currentVersion: "2.7.1", transport: { request in
            calls += 1
            url = request.url
            return try await withCheckedThrowingContinuation { reply = $0 }
        })
        for turn in 1...2 {
            service.setAutomaticChecks(true)
            try await eventually(timeout: 3) { reply != nil }
            service.checkNow()
            if turn == 1 { service.setAutomaticChecks(false) } else { service.stop() }
            let response = try XCTUnwrap(HTTPURLResponse(url: XCTUnwrap(url), statusCode: 200,
                                                         httpVersion: nil, headerFields: nil))
            reply?.resume(returning: (Data(#"{"tag_name":"v3.0.0","draft":false,"prerelease":false}"#.utf8),response))
            reply = nil
            try await Task.sleep(nanoseconds: 20_000_000)
            XCTAssertEqual(service.status, .idle)
            XCTAssertFalse(service.automatic)
            XCTAssertNil(service.latestVersion)
            XCTAssertNil(service.timer)
            XCTAssertEqual(calls, turn)
        }
    }

    func testImmediateOptOutPreventsQueuedTransport() async throws {
        let feed = Feed()
        let service = feed.service()
        service.setAutomaticChecks(true)
        service.setAutomaticChecks(false)
        await Task.yield()
        XCTAssertTrue(feed.calls.isEmpty)
        XCTAssertEqual(service.status, .idle)
        XCTAssertNil(service.timer)
    }
}
