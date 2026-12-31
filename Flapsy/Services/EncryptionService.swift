import Foundation
import CryptoKit
import CommonCrypto

/// Vault key derivation version.
enum VaultKeyVersion: UInt32 {
    case v1 = 1  // PBKDF2-SHA256 (600K iterations), no Secret Key
    case v2 = 2  // Argon2id (128MB/3/4) + HKDF-SHA256 with Secret Key
}

/// Handles AES-256-GCM encryption/decryption of the vault.
/// V1: PBKDF2-SHA256 (legacy). V2: Argon2id + HKDF + Secret Key.
final class EncryptionService {
    static let shared = EncryptionService()

    private init() {}

    /// Standalone v2 key derivation that does NOT store the key in EncryptionService.
    /// Used for password verification and export operations.
    static func deriveKeyV2Standalone(from password: String, salt: Data, secretKey: Data) -> SymmetricKey? {
        guard var argon2Output = Argon2Service.shared.deriveKey(from: password, salt: salt) else {
            return nil
        }

        let intermediateKey = SymmetricKey(data: argon2Output)
        argon2Output.resetBytes(in: 0..<argon2Output.count)

        let info = "com.knox.vault-key".data(using: .utf8)!
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: intermediateKey,
            salt: secretKey,
            info: info,
            outputByteCount: 32
        )
    }

    // MARK: - V1 Key Derivation (PBKDF2, 600K iterations) — Legacy

    /// Standalone v1 key derivation that does NOT store the key in EncryptionService.
    static func deriveKeyV1Standalone(from password: String, salt: Data) -> SymmetricKey? {
        guard let passwordData = password.data(using: .utf8) else { return nil }

        var derivedBytes = Data(count: 32)
        let iterations: UInt32 = 600_000

        let result = derivedBytes.withUnsafeMutableBytes { derivedBuf in
            salt.withUnsafeBytes { saltBuf in
                passwordData.withUnsafeBytes { passBuf in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passBuf.baseAddress?.assumingMemoryBound(to: Int8.self),
                        passwordData.count,
                        saltBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        iterations,
                        derivedBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        32
                    )
                }
            }
        }

        guard result == kCCSuccess else { return nil }
        let key = SymmetricKey(data: derivedBytes)
        derivedBytes.resetBytes(in: 0..<derivedBytes.count)
        return key
    }

    // MARK: - Convenience: Derive for Version

    /// Standalone key derivation (does NOT store in EncryptionService).
    static func deriveKeyStandalone(from password: String, salt: Data, version: VaultKeyVersion, secretKey: Data? = nil) -> SymmetricKey? {
        switch version {
        case .v1:
            return deriveKeyV1Standalone(from: password, salt: salt)
        case .v2:
            guard let sk = secretKey else { return nil }
            return deriveKeyV2Standalone(from: password, salt: salt, secretKey: sk)
        }
    }

    // MARK: - Encrypt

    /// Encrypts data using AES-256-GCM with a provided key.
    func encrypt(_ data: Data, using key: SymmetricKey) throws -> Data {
        let sealedBox = try AES.GCM.seal(data, using: key)
        guard let combined = sealedBox.combined else {
            throw EncryptionError.encryptionFailed
        }
        return combined
    }

    // MARK: - Decrypt

    /// Decrypts data using AES-256-GCM with a provided key.
    func decrypt(_ data: Data, using key: SymmetricKey) throws -> Data {
        let sealedBox = try AES.GCM.SealedBox(combined: data)
        return try AES.GCM.open(sealedBox, using: key)
    }

    // MARK: - HMAC Key Derivation

    static func hmacKey(for vaultKey: SymmetricKey) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: vaultKey, info: Data("com.knox.vault-hmac".utf8),
                               outputByteCount: 32)
    }

    /// Generates a cryptographically random salt.
    func generateSalt(byteCount: Int = 32) -> Data {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        guard status == errSecSuccess else {
            fatalError("SecRandomCopyBytes failed with status \(status) — cannot generate cryptographically secure salt")
        }
        return Data(bytes)
    }
}

// MARK: - Errors

enum EncryptionError: Error, LocalizedError, Equatable {
    case vaultChanged
    case secretKeyStorageFailed
    case encryptionFailed
    case decryptionFailed
    case invalidPassword
    case noKeyAvailable
    case keyDerivationFailed
    case saltMissing
    case saltCorrupted
    case secretKeyMissing
    case unsupportedVaultVersion(UInt32)
    case integrityCheckFailed

    var errorDescription: String? {
        switch self {
        case .vaultChanged: return "The vault file changed on disk. Lock and reopen it before saving."
        case .secretKeyStorageFailed: return "Could not securely save the Secret Key. Check that the Mac and Keychain are unlocked, then try again."
        case .encryptionFailed: return "Failed to encrypt data"
        case .decryptionFailed: return "Failed to decrypt data"
        case .invalidPassword: return "Incorrect master password or damaged vault"
        case .noKeyAvailable: return "No encryption key available"
        case .keyDerivationFailed: return "Key derivation failed"
        case .saltMissing: return "Salt file is missing"
        case .saltCorrupted: return "Salt file is corrupted — vault cannot be unlocked"
        case .secretKeyMissing: return "Secret Key is missing — use your Emergency Kit to recover"
        case .unsupportedVaultVersion(let v): return "This vault requires a newer version of Flapsy (vault version \(v))"
        case .integrityCheckFailed: return "Vault integrity check failed — file may be corrupted or tampered with"
        }
    }
}
