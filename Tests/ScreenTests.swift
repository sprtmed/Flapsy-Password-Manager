import XCTest
import SwiftUI
import AppKit

/// Render just the test view. Never capture the desktop, launch the production
/// delegate, or display a window to the user. Attachments contain disposable data.
@MainActor
final class ScreenTests: XCTestCase {
    func testEmergencyKitToLockAndRecoveryAtBothWindowSizes() async throws {
        _ = NSApplication.shared
        let f = try TestVault()
        try await f.create(keepOverlay: true)
        let root = ContentView()
            .environmentObject(f.model)
            .environmentObject(f.settings)
            .environmentObject(UpdateCheckService())
            .environmentObject(AutoLockService())
        let view = NSHostingView(rootView: root)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 420, height: 650),
                              styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = view
        defer { window.contentView = nil }
        let kit = try await capture(view, "first-kit")
        f.model.dismissSecretKeyDisplay()
        f.model.startImport()
        XCTAssertTrue(f.model.isOnboarding)
        XCTAssertTrue(f.model.showImportPreview)
        _ = try await capture(view, "onboarding-import")
        XCTAssertFalse(secureFields(in: view).isEmpty)
        f.model.cancelImport()
        try await f.approve(.revealSecret)
        XCTAssertTrue(f.model.showSecretKey)
        f.model.lock()
        let locked = try await capture(view, "locked")
        XCTAssertFalse(kit == locked)
        XCTAssertFalse(f.model.showSecretKey)
        XCTAssertTrue(f.model.displayedSecretKey.isEmpty)
        XCTAssertTrue(secureFields(in: view).allSatisfy { $0.stringValue.isEmpty })
        f.model.needsSecretKeyRecovery = true
        f.model.secretKeyRecoveryError = "Check your Emergency Kit format."
        window.setContentSize(NSSize(width: 320, height: 480))
        _ = try await capture(view, "recovery-compact")
        XCTAssertGreaterThanOrEqual(secureFields(in: view).count, 2)
        f.model.needsSecretKeyRecovery = false
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
        f.model.currentPanel = .settings
        f.model.requestApproval(.revealSecret)
        _ = try await capture(view, "approval-compact")
        XCTAssertTrue(f.model.displayedSecretKey.isEmpty)
        f.model.cancelReauth()
        f.model.startExportBackup()
        window.setContentSize(NSSize(width: 420, height: 650))
        _ = try await capture(view, "backup")
        XCTAssertGreaterThanOrEqual(secureFields(in: view).count, 3)
        f.model.lock()
        XCTAssertFalse(f.model.showExportSheet)
        _ = try await capture(view, "locked-after-export")
    }

    func testSecuritySummaryAtMinimumWidth() async throws {
        _ = NSApplication.shared
        let f = try TestVault()
        try await f.create()
        f.settings.checkForUpdates = false
        f.settings.breachCheckEnabled = true
        f.settings.theme = "light"
        f.model.secretStorageDescription = "Secure Enclave wrapped"
        let root = SecuritySummaryView(expanded: true)
            .environmentObject(f.model)
            .environmentObject(f.settings)
            .environment(\.theme, .light)
            .environment(\.colorScheme, .light)
            .frame(width: 288)
        let view = NSHostingView(rootView: root)
        view.frame = NSRect(origin: .zero, size: view.fittingSize)
        let window = NSWindow(contentRect: view.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = view
        defer { window.contentView = nil }
        XCTAssertEqual(view.frame.width, 288, accuracy: 1)
        XCTAssertGreaterThan(view.frame.height, 400)
        _ = try await capture(view, "security-compact")
    }

    func testUpdateSettingsInCompactLightAndDarkWindows() async throws {
        _ = NSApplication.shared
        let settings = SettingsViewModel(saveUpdatePreference: { _ in })
        let releases = UpdateCheckTests.Feed()
        let service = releases.service()
        let current = #"{"tag_name":"v2.7.1","draft":false,"prerelease":false}"#
        let next = releases.body
        for (i, label) in ["updates-current", "updates-new", "updates-offline"].enumerated() {
            settings.checkForUpdates = i != 2
            let theme: FlapsyTheme = i == 1 ? .dark : .light
            releases.body = i == 1 ? next : current
            releases.offline = i == 2
            service.checkNow()
            try await eventually(timeout: 3) { service.status != .checking }
            let root = UpdateSettingsView()
                .environmentObject(settings)
                .environmentObject(service)
                .environment(\.theme, theme)
                .environment(\.colorScheme, i == 1 ? .dark : .light)
                .padding(.horizontal, 14)
                .background(theme.cardBg)
                .frame(width: 288)
            let view = NSHostingView(rootView: root)
            view.frame = NSRect(origin: .zero, size: view.fittingSize)
            let window = NSWindow(contentRect: view.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = view
            defer { window.contentView = nil }
            XCTAssertEqual(view.frame.width, 288, accuracy: 1)
            XCTAssertGreaterThan(view.frame.height, 100)
            XCTAssertLessThan(view.frame.height, 240)
            _ = try await capture(view, label)
        }
    }

    func testManualButtonWorksWithAutomaticChecksOff() async throws {
        _ = NSApplication.shared
        let settings = SettingsViewModel(saveUpdatePreference: { _ in })
        settings.checkForUpdates = false
        let feed = UpdateCheckTests.Feed()
        let service = feed.service()
        let view = NSHostingView(rootView: UpdateSettingsView()
            .environmentObject(settings)
            .environmentObject(service)
            .background(FlapsyTheme.dark.cardBg)
            .frame(width: 260))
        view.frame = NSRect(origin: .zero, size: view.fittingSize)
        let window = NSWindow(contentRect: view.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = view
        // AppKit only delivers mouse events to an ordered window. Keep this
        // one transparent, offscreen and behind the user's windows.
        window.alphaValue = 0
        window.setFrameOrigin(NSPoint(x: -12000, y: -12000))
        window.orderBack(nil)
        defer { window.orderOut(nil); window.contentView = nil }
        view.layoutSubtreeIfNeeded()
        _ = try await capture(view, "updates-manual")
        // Send a click to the center of the button in this test window only.
        // Coordinates are in window points, measured from the compact layout.
        // Nothing is sent to the desktop or to an application outside XCTest.
        let point = NSPoint(x: view.bounds.midX, y: view.bounds.height - 90)
        func click(_ type: NSEvent.EventType) throws -> NSEvent {
            try XCTUnwrap(NSEvent.mouseEvent(with: type, location: point, modifierFlags: [],
                                            timestamp: ProcessInfo.processInfo.systemUptime,
                                            windowNumber: window.windowNumber, context: nil,
                                            eventNumber: 1, clickCount: 1, pressure: 1))
        }
        let down = try click(.leftMouseDown)
        let up = try click(.leftMouseUp)
        window.sendEvent(down)
        window.sendEvent(up)
        try await eventually(timeout: 3) { service.status == .available }
        XCTAssertEqual(feed.calls.count, 1)
        XCTAssertFalse(settings.checkForUpdates || service.automatic)
        XCTAssertNil(service.timer)
    }

    private func secureFields(in view: NSView) -> [NSSecureTextField] {
        if let field = view as? NSSecureTextField { return [field] }
        return view.subviews.flatMap { secureFields(in: $0) }
    }

    private func capture(_ view: NSView, _ label: String) async throws -> Data {
        try await Task.sleep(nanoseconds: 350_000_000)
        view.layoutSubtreeIfNeeded()
        let image = try XCTUnwrap(view.bitmapImageRepForCachingDisplay(in: view.bounds))
        view.cacheDisplay(in: view.bounds, to: image)
        let png = try XCTUnwrap(image.representation(using: .png, properties: [:]))
        let result = XCTAttachment(data: png, uniformTypeIdentifier: "public.png")
        result.name = label
        result.lifetime = .keepAlways
        add(result)
        return png
    }
}
