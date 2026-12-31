import Cocoa
import SwiftUI
import Combine
import Carbon.HIToolbox

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var window: NSWindow!
    private var eventMonitor: Any?
    private var localKeyMonitor: Any?
    private var hotKeyRef: EventHotKeyRef?
    private var cancellables = Set<AnyCancellable>()
    /// Browser site fetched while the vault was locked; applied to search after unlock.
    private var pendingBrowserSite: BrowserSite?
    private var browserRequest = UUID()

    // Shared state injected into SwiftUI
    let vaultViewModel = VaultViewModel()
    let settingsViewModel = SettingsViewModel()

    // Auto-lock service
    private let autoLockService = AutoLockService()

    // Update check service
    let updateCheckService = UpdateCheckService()

    func applicationDidFinishLaunching(_ notification: Notification) {
        AntiDebugService.denyDebuggerAttachment()

        // Wire VaultViewModel ↔ SettingsViewModel
        vaultViewModel.settingsViewModel = settingsViewModel

        setupStatusItem()
        setupWindow()
        setupEventMonitor()
        setupLocalKeyMonitor()
        registerGlobalHotKey()
        observeStateChanges()
        updateCheckService.setAutomaticChecks(UpdateCheckService.isEnabled)
    }

    // MARK: - Observe ViewModel Changes

    private func observeStateChanges() {
        // The saved preference is available before unlock. Don't replace it
        // with the initial value of the as-yet unloaded vault settings.
        settingsViewModel.$checkForUpdates.dropFirst()
            .sink { [weak self] enabled in self?.updateCheckService.setAutomaticChecks(enabled) }
            .store(in: &cancellables)

        NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.updateCheckService.refreshIfDue() }
            .store(in: &cancellables)

        // Update menu bar icon when settings change
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(updateMenuBarIcon),
            name: .menuBarIconChanged,
            object: nil
        )

        // Keep the menu bar due-task count current: task edits, lock/unlock, and midnight
        Publishers.Merge(
            vaultViewModel.$tasks.map { _ in () },
            vaultViewModel.$isUnlocked.map { _ in () }
        )
        .debounce(for: .milliseconds(200), scheduler: RunLoop.main)
        .sink { [weak self] _ in self?.updateMenuBarIcon() }
        .store(in: &cancellables)
        NotificationCenter.default.publisher(for: .NSCalendarDayChanged)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.updateMenuBarIcon() }
            .store(in: &cancellables)

        autoLockService.observeSystem { [weak self] in
            guard let self else { return }
            self.pendingBrowserSite = nil
            self.browserRequest = UUID()
            self.vaultViewModel.lock()
        }

        Publishers.CombineLatest3(vaultViewModel.$isUnlocked, settingsViewModel.$autoLockEnabled,
                                  settingsViewModel.$autoLockMinutes)
            .receive(on: RunLoop.main)
            .sink { [weak self] unlocked, enabled, minutes in
                guard let self else { return }
                self.autoLockService.setIdleTimeout(minutes: unlocked && enabled ? Int(minutes) : nil,
                                                    window: self.window)
            }
            .store(in: &cancellables)

        vaultViewModel.$isUnlocked
            .receive(on: RunLoop.main)
            .sink { [weak self] unlocked in
                guard let self, unlocked, let site = self.pendingBrowserSite else { return }
                self.pendingBrowserSite = nil
                guard self.window.isVisible, self.settingsViewModel.fillSearchFromBrowser,
                      self.vaultViewModel.isUnlocked else { return }
                self.applySearchSite(site)
            }
            .store(in: &cancellables)
    }

    // MARK: - Status Item

    private func setupStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)

        if let button = statusItem.button {
            let config = NSImage.SymbolConfiguration(pointSize: 15, weight: .medium)
            let image = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: "Flapsy")
            button.image = image?.withSymbolConfiguration(config)
            button.image?.isTemplate = true
            button.imagePosition = .imageLeading
            button.action = #selector(toggleWindow)
            button.target = self
        }
    }

    @objc private func updateMenuBarIcon() {
        guard let button = statusItem.button else { return }

        let iconName = settingsViewModel.menuBarIcon
        let showLabel = settingsViewModel.menuBarShowLabel
        let label = settingsViewModel.menuBarLabel

        let option = MenuBarIconOption.allOptions.first { $0.id == iconName }
        let sfSymbol = option?.sfSymbol ?? "lock.shield.fill"

        let config = NSImage.SymbolConfiguration(pointSize: 15, weight: .medium)
        let image = NSImage(systemSymbolName: sfSymbol, accessibilityDescription: "Flapsy")
        button.image = image?.withSymbolConfiguration(config)
        button.image?.isTemplate = true

        // Optional due-task count (tasks are only readable while unlocked)
        let dueCount = settingsViewModel.showDueTasksInMenuBar && vaultViewModel.isUnlocked
            ? vaultViewModel.dueTaskCount : 0
        var parts: [String] = []
        if showLabel { parts.append(label) }
        if dueCount > 0 { parts.append("\(dueCount)") }

        if parts.isEmpty {
            button.title = ""
            button.imagePosition = .imageOnly
        } else {
            button.title = " " + parts.joined(separator: " \u{00B7} ")
            button.imagePosition = .imageLeading
        }
    }

    // MARK: - Window

    private func setupWindow() {
        let contentView = ContentView()
            .environmentObject(vaultViewModel)
            .environmentObject(settingsViewModel)
            .environmentObject(updateCheckService)
            .environmentObject(autoLockService)

        let hostingController = NSHostingController(rootView: contentView)

        window = NSWindow(contentViewController: hostingController)
        window.styleMask = [.titled, .closable, .resizable, .fullSizeContentView]
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = true
        window.level = .floating
        window.backgroundColor = .clear
        window.hasShadow = true
        window.isReleasedWhenClosed = false
        window.minSize = NSSize(width: 320, height: 480)
        window.maxSize = NSSize(width: 420, height: 650)
        window.setContentSize(NSSize(width: 420, height: 650))

        // Hide the traffic light buttons (close/minimize/zoom)
        window.standardWindowButton(.closeButton)?.isHidden = true
        window.standardWindowButton(.miniaturizeButton)?.isHidden = true
        window.standardWindowButton(.zoomButton)?.isHidden = true
    }

    private func hideWindow() {
        browserRequest = UUID()
        pendingBrowserSite = nil
        vaultViewModel.clearBrowserContext()
        vaultViewModel.hideRecoveryInformation()
        window.orderOut(nil)
    }

    func applicationDidHide(_ notification: Notification) {
        vaultViewModel.hideRecoveryInformation()
    }

    @objc func toggleWindow() {
        if window.isVisible {
            hideWindow()
        } else {
            // Capture the app the user came from before we activate ourselves
            let sourceApp = NSWorkspace.shared.frontmostApplication
            updateCheckService.refreshIfDue()

            // Forget the previous site; it's re-detected below if the setting is on
            vaultViewModel.clearBrowserContext()
            pendingBrowserSite = nil

            // Reset runtime pin state to the persisted default each time window opens
            settingsViewModel.isWindowPinned = settingsViewModel.keepWindowOpen
            positionWindowBelowStatusItem()
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)

            // Auto-focus search when vault is unlocked on the list or Notes panel
            if vaultViewModel.isUnlocked && vaultViewModel.currentPanel == .list {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [weak self] in
                    self?.vaultViewModel.isSearchFocused = true
                }
            } else if vaultViewModel.isUnlocked && vaultViewModel.currentPanel == .notes && vaultViewModel.selectedNoteID == nil {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [weak self] in
                    self?.vaultViewModel.isNoteSearchFocused = true
                }
            }

            if settingsViewModel.fillSearchFromBrowser {
                prefillSearchFromBrowser(sourceApp)
            }
        }
    }

    // MARK: - Pre-fill Search From Browser

    private func prefillSearchFromBrowser(_ app: NSRunningApplication?) {
        guard BrowserDomainService.shared.isSupportedBrowser(app) else { return }

        let searchAtRequest = vaultViewModel.searchText
        let request = UUID()
        browserRequest = request
        vaultViewModel.refreshBrowserSite = { [weak self] callback in
            guard let self, self.browserRequest == request, self.window.isKeyWindow,
                  app?.isTerminated == false else { callback(nil); return }
            BrowserDomainService.shared.fetchSite(from: app) { [weak self] current in
                guard let self, self.browserRequest == request, self.window.isKeyWindow,
                      app?.isTerminated == false else { callback(nil); return }
                callback(current)
            }
        }
        BrowserDomainService.shared.fetchSite(from: app) { [weak self] site in
            guard let self, let site, self.browserRequest == request, self.window.isVisible,
                  self.settingsViewModel.fillSearchFromBrowser, self.vaultViewModel.refreshBrowserSite != nil else { return }
            if self.vaultViewModel.isUnlocked {
                // Remember the site even if the user already typed, but don't overwrite their text
                self.vaultViewModel.browserSite = site
                guard self.vaultViewModel.searchText == searchAtRequest else { return }
                self.applySearchSite(site)
            } else {
                self.pendingBrowserSite = site
            }
        }
    }

    private func applySearchSite(_ site: BrowserSite) {
        vaultViewModel.browserSite = site
        guard vaultViewModel.currentPanel == .list else { return }
        vaultViewModel.searchText = site.domain

        // Select the pre-filled text so typing replaces it
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            if let editor = self?.window.firstResponder as? NSTextView, editor.string == site.domain {
                editor.selectAll(nil)
            }
        }
    }

    private func positionWindowBelowStatusItem() {
        guard let button = statusItem.button,
              let buttonWindow = button.window,
              let screen = buttonWindow.screen else { return }

        let buttonRect = buttonWindow.convertToScreen(button.convert(button.bounds, to: nil))
        let windowSize = window.frame.size

        // Center the window horizontally below the status item
        var x = buttonRect.midX - windowSize.width / 2
        let y = buttonRect.minY - windowSize.height - 4

        // Keep within screen bounds
        let screenFrame = screen.visibleFrame
        x = max(screenFrame.minX + 8, min(x, screenFrame.maxX - windowSize.width - 8))

        window.setFrameOrigin(NSPoint(x: x, y: y))
    }

    /// Validates that the window is still within visible screen bounds after
    /// display configuration changes (e.g., monitor disconnected).
    private func validateWindowPlacement() -> Bool {
        guard let screen = NSScreen.main else { return false }
        let frame = window.frame
        let visibleFrame = screen.visibleFrame
        let onScreen = frame.intersects(visibleFrame)
        if !onScreen { positionWindowBelowStatusItem() }
        return onScreen
    }

    // MARK: - Click Outside to Dismiss

    private func setupEventMonitor() {
        eventMonitor = NSEvent.addGlobalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown]
        ) { [weak self] event in
            guard let self = self, self.window.isVisible else { return }

            // If pinned, don't dismiss on click-outside
            if self.settingsViewModel.isWindowPinned { return }

            // Don't dismiss if clicking the status bar button (toggle handles that)
            if let button = self.statusItem.button,
               let buttonWindow = button.window {
                let buttonRect = buttonWindow.convertToScreen(button.convert(button.bounds, to: nil))
                if buttonRect.contains(NSEvent.mouseLocation) { return }
            }

            self.hideWindow()
        }
    }

    private func setupLocalKeyMonitor() {
        localKeyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self = self else { return event }
            if event.keyCode == 53 && self.window.isVisible {
                return self.handleEscape(event)
            }
            return event
        }
    }

    /// Esc closes the innermost thing first and goes back one level; it hides the window
    /// (even when pinned) only from the password list or the lock screen.
    private func handleEscape(_ event: NSEvent) -> NSEvent? {
        let vault = vaultViewModel

        // Alerts, sheets and prompts handle Esc themselves (their Cancel button)
        if window.attachedSheet != nil || NSApp.keyWindow !== window || vault.isModalOverlayShown {
            return event
        }
        guard vault.isUnlocked else {
            hideWindow()
            return nil
        }

        // Open dropdowns / date pickers: just close them
        if vault.openHeaderMenu != nil || vault.openTaskDateMenu != nil
            || vault.openTaskDatePicker != nil || vault.showTodoScopeDatePicker {
            withAnimation(.easeOut(duration: 0.1)) {
                vault.openHeaderMenu = nil
                vault.openTaskDateMenu = nil
                vault.openTaskDatePicker = nil
                vault.showTodoScopeDatePicker = false
            }
            return nil
        }
        if vault.showFindInNote {
            withAnimation(.easeInOut(duration: 0.15)) { vault.showFindInNote = false }
            return nil
        }
        if vault.showExpandedNote {
            vault.showExpandedNote = false
            return nil
        }

        // Never throw away unsaved edits with Esc
        if vault.isEditingItem || vault.hasUnsavedNewItem { return nil }

        if withAnimation(.easeInOut(duration: 0.15), { vault.goBack() }) { return nil }

        hideWindow()
        return nil
    }

    // MARK: - Global Hotkey (⌘+Shift+P)

    private func registerGlobalHotKey() {
        var hotKeyID = EventHotKeyID()
        hotKeyID.signature = OSType(0x464C5059) // "FLPY"
        hotKeyID.id = 1

        let modifiers: UInt32 = UInt32(cmdKey | shiftKey)
        let keyCode: UInt32 = UInt32(kVK_ANSI_P)

        var eventType = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))

        InstallEventHandler(GetApplicationEventTarget(), { (_, event, userData) -> OSStatus in
            guard let userData = userData else { return OSStatus(eventNotHandledErr) }
            let delegate = Unmanaged<AppDelegate>.fromOpaque(userData).takeUnretainedValue()
            DispatchQueue.main.async {
                delegate.toggleWindow()
            }
            return noErr
        }, 1, &eventType, Unmanaged.passUnretained(self).toOpaque(), nil)

        RegisterEventHotKey(keyCode, modifiers, hotKeyID, GetApplicationEventTarget(), 0, &hotKeyRef)
    }

    // MARK: - Cleanup

    func applicationWillTerminate(_ notification: Notification) {
        updateCheckService.stop()
        // Flush and clear the session, including any clipboard entry we still own.
        vaultViewModel.lock()

        // Clean up monitors
        autoLockService.stop()
        if let monitor = eventMonitor {
            NSEvent.removeMonitor(monitor)
        }
        if let monitor = localKeyMonitor {
            NSEvent.removeMonitor(monitor)
        }
        if let hotKey = hotKeyRef {
            UnregisterEventHotKey(hotKey)
        }
    }
}

// MARK: - Notification Names

extension Notification.Name {
    static let menuBarIconChanged = Notification.Name("menuBarIconChanged")
}
