import Cocoa
import Combine

/// Sleep and session observers live for the app's lifetime. Turning off idle
/// locking only removes the local input monitor and countdown.
final class AutoLockService: ObservableObject {
    @Published private(set) var remainingSeconds: Int?
    private var monitor: Any?
    private var timer: Timer?
    private var lastActivity: TimeInterval = 0
    private var timeout: TimeInterval = 0
    private var onLock: (() -> Void)?
    private let workspace: NotificationCenter
    private let distributed: NotificationCenter
    private let now: () -> TimeInterval
    static let lockNotification = Notification.Name("com.apple.screenIsLocked")
    private static let events: [Notification.Name] = [
        NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
        NSWorkspace.screensDidWakeNotification, NSWorkspace.sessionDidResignActiveNotification
    ]

    init(workspace: NotificationCenter = NSWorkspace.shared.notificationCenter,
         distributed: NotificationCenter = DistributedNotificationCenter.default(),
         now: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.workspace = workspace
        self.distributed = distributed
        self.now = now
    }

    func observeSystem(onLock: @escaping () -> Void) {
        stop()
        self.onLock = onLock
        for name in Self.events {
            workspace.addObserver(self, selector: #selector(lockEvent), name: name, object: nil)
        }
        // Additional best-effort signal. Retain the documented workspace
        // notifications independently of this macOS-specific notification.
        if let center = distributed as? DistributedNotificationCenter {
            center.addObserver(self, selector: #selector(lockEvent), name: Self.lockNotification,
                               object: nil, suspensionBehavior: .deliverImmediately)
        } else {
            distributed.addObserver(self, selector: #selector(lockEvent), name: Self.lockNotification, object: nil)
        }
    }

    func setIdleTimeout(minutes: Int?, window: NSWindow?) {
        stopIdle()
        guard let minutes else { return }
        timeout = TimeInterval(min(30, max(1, minutes)) * 60)
        recordActivity()
        if let window {
            monitor = NSEvent.addLocalMonitorForEvents(
                matching: [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel, .leftMouseDragged]
            ) { [weak self, weak window] event in
                if let window, event.window === window { self?.recordActivity() }
                return event
            }
        }
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.tick() }
        self.timer = timer
        RunLoop.main.add(timer, forMode: .common)
    }

    func recordActivity() {
        lastActivity = now()
        remainingSeconds = Int(timeout)
    }

    func tick() {
        guard timeout > 0 else { return }
        let remaining = timeout - (now() - lastActivity)
        if remaining <= 0 {
            triggerLock()
        } else {
            remainingSeconds = Int(remaining.rounded(.up))
        }
    }

    @objc private func lockEvent(_ notification: Notification) {
        if Thread.isMainThread { triggerLock() }
        else { DispatchQueue.main.async { [weak self] in self?.triggerLock() } }
    }

    private func triggerLock() {
        stopIdle()
        onLock?()
    }

    private func stopIdle() {
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        timer?.invalidate()
        timer = nil
        remainingSeconds = nil
        timeout = 0
    }

    func stop() {
        stopIdle()
        workspace.removeObserver(self)
        distributed.removeObserver(self)
        onLock = nil
    }

    deinit { stop() }
}
