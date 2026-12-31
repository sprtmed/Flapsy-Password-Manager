import XCTest
import SwiftUI
import AppKit

/// Render just the test view. Never capture the desktop, launch the production
/// delegate, or make a window visible. Attachments contain disposable data.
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
