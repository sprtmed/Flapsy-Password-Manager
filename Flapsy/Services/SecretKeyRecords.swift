import Foundation
import Security

enum SecretRecord: String, CaseIterable {
    case plain = "vault-secret-key"
    case wrapped = "vault-secret-key-wrapped"
    case device = "vault-secret-key-device-v1"
    case legacyDevice = "com.knox.app.se-wrapping-key"
}

protocol SecretKeyRecords {
    /// An inaccessible record throws. Only a missing record returns nil.
    func read(_ record: SecretRecord) throws -> Data?
    func save(_ data: Data, for record: SecretRecord) throws
    func remove(_ record: SecretRecord) throws
}

struct KeychainSecretRecords: SecretKeyRecords {
    private func query(_ record: SecretRecord) -> [String: Any] {
        if record == .legacyDevice {
            return [kSecClass as String: kSecClassKey,
                    kSecAttrApplicationTag as String: Data(record.rawValue.utf8)]
        }
        // Keep the original local, non-synchronizing macOS Keychain domain.
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "com.knox.app",
                kSecAttrAccount as String: record.rawValue]
    }

    func read(_ record: SecretRecord) throws -> Data? {
        var request = query(record)
        request[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw EncryptionError.secretKeyStorageFailed
        }
        return data
    }

    func save(_ data: Data, for record: SecretRecord) throws {
        guard record != .legacyDevice else { throw EncryptionError.secretKeyStorageFailed }
        let match = query(record)
        let fields = [kSecValueData as String: data]
        // A wrapping key is created once. Never replace one during a read error.
        var status = record == .device ? errSecItemNotFound :
            SecItemUpdate(match as CFDictionary, fields as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(match.merging(fields) { _, value in value } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw EncryptionError.secretKeyStorageFailed }
    }

    func remove(_ record: SecretRecord) throws {
        let status = SecItemDelete(query(record) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw EncryptionError.secretKeyStorageFailed
        }
    }
}
