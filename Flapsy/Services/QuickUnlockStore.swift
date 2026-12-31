import Foundation
import Security

/// Only quick-unlock records live here. The vault Secret Key has a separate
/// lifecycle and must never be selected by a shortcut cleanup query.
struct QuickUnlockStore {
    typealias Query = [String: Any]

    struct Operations {
        var copy: (Query, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus
        var add: (Query) -> OSStatus
        var update: (Query, Query) -> OSStatus
        var delete: (Query) -> OSStatus

        static let system = Operations(
            copy: { SecItemCopyMatching($0 as CFDictionary, $1) },
            add: { SecItemAdd($0 as CFDictionary, nil) },
            update: { SecItemUpdate($0 as CFDictionary, $1 as CFDictionary) },
            delete: { SecItemDelete($0 as CFDictionary) }
        )
    }

    private enum Entry: String {
        case legacy = "vault-derived-key"
        case current = "vault-quick-unlock-se-v1"
    }

    let service: String
    let operations: Operations

    private func query(_ entry: Entry) -> Query {
        // v2.6.x and v2.7.0 used the local, file-based macOS Keychain.
        // Explicitly select it. An unspecified SecItem query can also go to
        // the Data Protection Keychain, which uses different entitlements.
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: entry.rawValue,
         kSecUseDataProtectionKeychain as String: false]
    }

    func envelope() throws -> Data? {
        var request = query(.current)
        request[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = operations.copy(request, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw QuickUnlockIssue.read(status) }
        guard let data = result as? Data else { throw QuickUnlockIssue.verification }
        return data
    }

    /// Only write an envelope that has already been opened with the hardware
    /// key. Verify the exact persisted bytes before enabling the shortcut.
    func save(_ data: Data) throws {
        let match = query(.current)
        let fields = [kSecValueData as String: data]
        var status = operations.update(match, fields)
        if status == errSecItemNotFound {
            status = operations.add(match.merging(fields) { _, value in value })
        }
        guard status == errSecSuccess else { throw QuickUnlockIssue.write(status) }
        do {
            guard try envelope() == data else { throw QuickUnlockIssue.verification }
        } catch {
            let failure = error
            try removeCurrent()
            throw failure
        }
    }

    func retireLegacy() throws { try remove(.legacy) }
    func removeCurrent() throws { try remove(.current) }

    /// A status-only lookup requests neither the password nor a reference.
    /// Never ask macOS to delete an entry that isn't there. Check the end
    /// state even when a delete reports success or a concurrent removal.
    private func remove(_ entry: Entry) throws {
        let match = query(entry)
        let failure: (OSStatus) -> QuickUnlockIssue = entry == .legacy
            ? QuickUnlockIssue.legacy : QuickUnlockIssue.removal
        let before = operations.copy(match, nil)
        if before == errSecItemNotFound { return }
        guard before == errSecSuccess else { throw failure(before) }
        let deletion = operations.delete(match)
        let after = operations.copy(match, nil)
        if after == errSecItemNotFound { return }
        if after != errSecSuccess { throw failure(after) }
        if deletion != errSecSuccess && deletion != errSecItemNotFound { throw failure(deletion) }
        throw QuickUnlockIssue.stillPresent(legacy: entry == .legacy)
    }
}

enum QuickUnlockIssue: Error, Equatable {
    case legacy(OSStatus), removal(OSStatus), read(OSStatus), write(OSStatus)
    case stillPresent(legacy: Bool), verification, unavailable, cancelled, authentication, hardware

    var message: String {
        switch self {
        case .legacy(let code): return keychain("Couldn’t retire the old shortcut.", code)
        case .removal(let code): return keychain("Couldn’t remove the Touch ID shortcut.", code)
        case .read(let code): return keychain("Couldn’t read the Touch ID shortcut.", code)
        case .write(let code): return keychain("Couldn’t save the Touch ID shortcut.", code)
        case .stillPresent(let legacy):
            return legacy ? "The old shortcut is still in Keychain. Use your master password and retry Touch ID."
                          : "The Touch ID shortcut is still in Keychain. Unlock your login keychain and retry."
        case .verification: return "Couldn’t verify the saved Touch ID shortcut. Use your master password."
        case .unavailable: return "Touch ID is unavailable. Check your enrolled fingerprints in System Settings."
        case .cancelled: return "Touch ID setup was cancelled."
        case .authentication: return "Touch ID couldn’t verify your fingerprint. Try again."
        case .hardware: return "Couldn’t verify the Secure Enclave key. Unlock your Mac and retry Touch ID."
        }
    }

    private func keychain(_ reason: String, _ code: OSStatus) -> String {
        let action: String
        switch code {
        case errSecInteractionNotAllowed, errSecNotAvailable:
            action = "Unlock your Mac and login keychain, then retry."
        case errSecAuthFailed, errSecUserCanceled:
            action = "Check your login keychain permissions, then retry."
        default: action = "Use your master password. Report this code if it persists."
        }
        return "\(reason) \(action) (\(code))"
    }
}
