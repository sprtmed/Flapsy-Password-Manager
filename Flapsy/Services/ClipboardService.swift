import AppKit
import Foundation

final class ClipboardService {
    static let shared = ClipboardService()
    private var clearTimer: Timer?
    private var lastChangeCount: Int = 0

    /// Pasteboard type that signals to clipboard managers (1Password, KeePassXC,
    /// Paste, Alfred, etc.) that the content is sensitive and should not be recorded.
    private static let concealedType = NSPasteboard.PasteboardType(
        "org.nspasteboard.ConcealedType"
    )

    private let pasteboard: NSPasteboard

    init(pasteboard: NSPasteboard = .general) {
        self.pasteboard = pasteboard
    }

    /// Copies a string to the clipboard and optionally schedules auto-clear.
    /// Marks the content as "concealed" so well-behaved clipboard managers
    /// will not persist it in their history.
    func copy(_ string: String, clearAfter seconds: Int?) {
        cancelClear()
        // Publish the marker and value as a single pasteboard item.
        let item = NSPasteboardItem()
        guard item.setData(Data(), forType: Self.concealedType),
              item.setString(string, forType: .string) else { return }
        pasteboard.clearContents()
        guard pasteboard.writeObjects([item]) else { lastChangeCount = 0; return }
        lastChangeCount = pasteboard.changeCount

        if let seconds = seconds, seconds > 0 {
            scheduleClear(after: seconds)
        }
    }

    /// Schedules the clipboard to be cleared after `seconds`.
    /// Only clears if the clipboard still holds the content we placed (avoids
    /// accidentally erasing something the user copied from another app).
    func scheduleClear(after seconds: Int) {
        clearTimer?.invalidate()
        let expectedCount = lastChangeCount
        let timer = Timer(timeInterval: TimeInterval(seconds), repeats: false) { [weak self] _ in
            guard let pasteboard = self?.pasteboard else { return }
            if pasteboard.changeCount == expectedCount {
                pasteboard.clearContents()
            }
        }
        clearTimer = timer
        RunLoop.main.add(timer, forMode: .common)
    }

    /// Cancels a pending clipboard clear.
    func cancelClear() {
        clearTimer?.invalidate()
        clearTimer = nil
    }

    /// Clears the clipboard immediately if it still holds content we placed,
    /// and cancels any pending auto-clear timer.
    func forceClearIfOwned() {
        clearTimer?.invalidate()
        clearTimer = nil
        if pasteboard.changeCount == lastChangeCount && lastChangeCount != 0 {
            pasteboard.clearContents()
        }
        lastChangeCount = 0
    }
}
