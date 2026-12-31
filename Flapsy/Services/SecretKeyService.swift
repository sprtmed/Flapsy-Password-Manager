import Foundation
import Security

/// Manages the 128-bit Secret Key that supplements the master password.
///
/// The key can be hardware-wrapped or kept in the user's Keychain. Reveal
/// outside first-time setup requires a fresh master-password check.
///
/// Key derivation chain:
///   passwordKey = Argon2id(password, salt)
///   finalKey = HKDF-SHA256(ikm: passwordKey, salt: secretKey, info: "com.knox.vault-key")
final class SecretKeyService: SecretKeyStoring {
    static let shared = SecretKeyService(records: KeychainSecretRecords())
    static let keyLength = 16
    private let records: SecretKeyRecords
    private let hardware: SecureEnclaveService

    init(records: SecretKeyRecords, useHardware: Bool = true) {
        self.records = records
        hardware = SecureEnclaveService(records: records, useHardware: useHardware)
    }

    // MARK: - Generate

    /// Generates a new cryptographically random 128-bit Secret Key.
    func generateSecretKey() -> Data {
        var bytes = [UInt8](repeating: 0, count: SecretKeyService.keyLength)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            fatalError("SecRandomCopyBytes failed — system RNG unavailable")
        }
        return Data(bytes)
    }

    // MARK: - Storage

    private var plain: Data? {
        guard let data = try? records.read(.plain), data.count == Self.keyLength else { return nil }
        return data
    }

    private var unwrapped: Data? {
        guard let wrapped = try? records.read(.wrapped),
              let data = try? hardware.unwrapSecretKey(wrapped),
              data.count == Self.keyLength else { return nil }
        return data
    }

    func retrieveSecretKey() -> Data? { unwrapped ?? plain }

    var storageDescription: String {
        do {
            let raw = try records.read(.plain)
            if let raw, raw.count != Self.keyLength { return "Unknown" }
            if let wrapped = try records.read(.wrapped) {
                let recovered = try hardware.unwrapSecretKey(wrapped)
                guard recovered.count == Self.keyLength else { return "Unknown" }
                if let raw { return raw == recovered ? "Wrapped + Keychain copy" : "Unknown" }
                return "Secure Enclave wrapped"
            }
            return raw == nil ? "Unavailable" : "Keychain"
        } catch {
            // A read error cannot establish that another copy is absent.
            return "Unknown"
        }
    }

    private func persistWrapped(_ wrapped: Data, secret: Data, previous: Data?) throws -> Bool {
        guard try hardware.unwrapSecretKey(wrapped) == secret else { return false }
        try records.save(wrapped, for: .wrapped)
        guard unwrapped == secret else {
            if let previous { try records.save(previous, for: .wrapped) }
            else { try records.remove(.wrapped) }
            return false
        }
        // Keep the readable hardware copy if the old item cannot be removed.
        // Report both copies in Settings and try cleanup on subsequent unlocks.
        try? records.remove(.plain)
        return true
    }

    /// Check hardware operations before changing storage, then verify the
    /// persisted bytes before deleting any earlier Keychain-only copy.
    @discardableResult
    func storeSecretKey(_ keyData: Data) -> Bool {
        guard keyData.count == Self.keyLength else { return false }
        do {
            let previous = try records.read(.wrapped)
            if hardware.isAvailable {
                // Availability describes the Mac, not whether its device key
                // can be used right now. A locked session or failed operation
                // must never silently provision a Keychain-only secret.
                let candidate = try hardware.wrapSecretKey(keyData)
                return try persistWrapped(candidate, secret: keyData, previous: previous)
            }
            // Never replace a wrapped record with an unwrapped fallback,
            // including when the existing record is temporarily inaccessible.
            guard previous == nil else { return false }
            try records.save(keyData, for: .plain)
            return plain == keyData
        } catch {
            return false
        }
    }

    func migrateToSecureEnclaveIfNeeded() {
        guard hardware.isAvailable, let plain else { return }
        do {
            if try records.read(.wrapped) != nil {
                if unwrapped == plain { try records.remove(.plain) }
                return
            }
            // No fallback rewrite during migration. The existing key stays
            // usable if any provisioning, persistence or readback step fails.
            let wrapped = try hardware.wrapSecretKey(plain)
            _ = try persistWrapped(wrapped, secret: plain, previous: nil)
        } catch {
            return
        }
    }

    @discardableResult
    func deleteSecretKey() -> Bool {
        var removed = true
        for record in SecretRecord.allCases {
            do { try records.remove(record) }
            catch { removed = false }
        }
        return removed
    }

    // MARK: - Display Format

    /// Formats a Secret Key as a human-readable string for the "Emergency Kit".
    /// 26 Base32 characters, grouped in fives.
    static func formatForDisplay(_ keyData: Data) -> String {
        let base32 = base32Encode(keyData)
        // Group into chunks of 5 separated by dashes
        var result = ""
        for (i, char) in base32.enumerated() {
            if i > 0 && i % 5 == 0 { result += "-" }
            result.append(char)
        }
        return result
    }

    /// Parses a displayed Secret Key string back to Data.
    /// Strips dashes/spaces, decodes base32.
    static func parseFromDisplay(_ input: String) -> Data? {
        let cleaned = input
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: " ", with: "")
            .uppercased()
        guard cleaned.count == 26, let bytes = base32Decode(cleaned),
              bytes.count == keyLength, base32Encode(bytes) == cleaned else { return nil }
        return bytes
    }

    // MARK: - Base32 (RFC 4648)

    private static let base32Alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    static func base32Encode(_ data: Data) -> String {
        var result = ""
        var bits: UInt64 = 0
        var bitCount = 0

        for byte in data {
            bits = (bits << 8) | UInt64(byte)
            bitCount += 8
            while bitCount >= 5 {
                bitCount -= 5
                let index = Int((bits >> bitCount) & 0x1F)
                result.append(base32Alphabet[index])
            }
        }

        if bitCount > 0 {
            let index = Int((bits << (5 - bitCount)) & 0x1F)
            result.append(base32Alphabet[index])
        }

        return result
    }

    static func base32Decode(_ string: String) -> Data? {
        var bits: UInt64 = 0
        var bitCount = 0
        var result = Data()

        for char in string {
            guard let idx = base32Alphabet.firstIndex(of: char) else { return nil }
            bits = (bits << 5) | UInt64(idx)
            bitCount += 5
            if bitCount >= 8 {
                bitCount -= 8
                result.append(UInt8((bits >> bitCount) & 0xFF))
            }
        }

        return result
    }
}
