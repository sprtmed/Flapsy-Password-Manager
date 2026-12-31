import XCTest
import AppKit

@MainActor
final class InteractionTests: XCTestCase {
    func testShortcutNeedsExactSecureOriginAndNoOtherLogin() async throws {
        let f = try TestVault()
        try await f.create()
        f.settings.fillSearchFromBrowser = true
        let browser = try XCTUnwrap(BrowserDomainService.site(fromURL: "https://login.example.test:443/start"))
        f.model.browserSite = browser
        f.model.searchText = browser.domain
        f.model.refreshBrowserSite = { $0(browser) }
        for item in [
            TestVault.login(url: "", name: "Example"),
            TestVault.login(url: "", notes: "Notes about example.test"),
            TestVault.login(url: "https://example.test"),
            TestVault.login(url: "https://www.login.example.test"),
            TestVault.login(url: "http://login.example.test"),
            TestVault.login(url: "https://login.example.test:9090"),
            TestVault.login(url: "login.example.test"),
            TestVault.login(url: "https://other.example.test"),
            TestVault.login(url: "https://tester@login.example.test"),
            TestVault.login(password: "")
        ] {
            f.model.items = [item]
            XCTAssertNil(f.model.readySiteMatch)
        }
        let exact = TestVault.login()
        f.model.items = [exact, TestVault.login()]
        XCTAssertNil(f.model.readySiteMatch)
        XCTAssertNil(f.model.readySiteMatch(in: [exact]))
        f.model.items = [exact]
        XCTAssertEqual(f.model.readySiteMatch?.id, exact.id)
        f.settings.fillSearchFromBrowser = false
        XCTAssertNil(f.model.readySiteMatch)
    }

    func testTabChangeSelectionAndLockCancelQueuedClipboardCopy() async throws {
        let f = try TestVault()
        try await f.create()
        let login = TestVault.login()
        let site = try XCTUnwrap(BrowserDomainService.site(fromURL: "https://login.example.test/home"))
        let other = BrowserDomainService.site(fromURL: "https://other.example.test")
        f.model.items = [login]
        f.settings.fillSearchFromBrowser = true
        f.model.browserSite = site
        f.model.searchText = site.domain
        f.model.refreshBrowserSite = { $0(other) }
        f.model.copyReadyPassword(login.id) { true }
        XCTAssertNil(f.board.string(forType: .string))
        f.model.refreshBrowserSite = { $0(site) }
        f.model.copyReadyPassword(login.id) { false }
        XCTAssertNil(f.board.string(forType: .string))
        f.model.copyReadyPassword(login.id) { true }
        XCTAssertTrue(f.board.string(forType: .string) == login.password)
        var pending: ((BrowserSite?) -> Void)?
        f.model.refreshBrowserSite = { pending = $0 }
        f.model.copyReadyPassword(login.id) { true }
        XCTAssertNotNil(pending)
        f.model.lock()
        pending?(site)
        XCTAssertNil(f.board.string(forType: .string))
    }

    func testAllCopyPathsHonorTimerAndOwnership() async throws {
        let f = try TestVault()
        try await f.create()
        f.settings.clipboardClearSeconds = 5
        let generator = GeneratorViewModel()
        generator.generatedPassword = "Generated synthetic fixture"
        generator.copyGenerated(using: f.model)
        XCTAssertNotNil(f.board.string(forType: .string))
        XCTAssertTrue(f.board.types?.contains(.init("org.nspasteboard.ConcealedType")) == true)
        try await eventually(timeout: 7) { f.board.string(forType: .string) == nil }
        try await f.approve(.revealSecret)
        f.model.copySecretKey()
        XCTAssertNotNil(f.board.string(forType: .string))
        try await eventually(timeout: 7) { f.board.string(forType: .string) == nil }
        f.model.copyPassword(of: TestVault.login(), fieldName: "pass")
        f.board.clearContents()
        f.board.setString("unrelated", forType: .string)
        try await Task.sleep(nanoseconds: 5_200_000_000)
        XCTAssertEqual(f.board.string(forType: .string), "unrelated")
        f.model.lock()
        XCTAssertEqual(f.board.string(forType: .string), "unrelated")
        generator.copyGenerated(using: f.model)
        XCTAssertEqual(f.board.string(forType: .string), "unrelated")
    }

    func testNativeNotificationRegistrationIsReversible() {
        let service = AutoLockService()
        service.observeSystem {}
        service.setIdleTimeout(minutes: nil, window: nil)
        service.stop()
        service.observeSystem {}
        service.stop()
    }

    func testSleepSwitchAndScreenSignalsRemainActiveWithoutIdleTimer() {
        let workspace = NotificationCenter(), screen = NotificationCenter()
        var time: TimeInterval = 100
        let service = AutoLockService(workspace: workspace, distributed: screen, now: { time })
        var fired = 0
        service.observeSystem { fired += 1 }
        service.setIdleTimeout(minutes: nil, window: nil)
        for event in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                      NSWorkspace.screensDidWakeNotification, NSWorkspace.sessionDidResignActiveNotification] {
            workspace.post(name: event, object: nil)
        }
        screen.post(name: AutoLockService.lockNotification, object: nil)
        XCTAssertEqual(fired, 5)
        service.setIdleTimeout(minutes: 1, window: nil)
        time += 55
        service.tick()
        XCTAssertEqual(service.remainingSeconds, 5)
        service.recordActivity()
        time += 58
        service.tick()
        XCTAssertEqual(service.remainingSeconds, 2)
        time += 2
        service.tick()
        XCTAssertEqual(fired, 6)
        service.stop()
        screen.post(name: AutoLockService.lockNotification, object: nil)
        XCTAssertEqual(fired, 6)
    }
}
