import Foundation
import Security
import CryptoKit

/// Manages a Secure Enclave-backed key that wraps/unwraps the vault Secret Key.
///
/// A hardware P-256 key protects the wrapping operation. The app handles
/// the recovered Secret Key in memory when it derives the vault key.
final class SecureEnclaveService {
    private let records: SecretKeyRecords
    let isAvailable: Bool

    init(records: SecretKeyRecords, useHardware: Bool = true) {
        self.records = records
        isAvailable = useHardware && SecureEnclave.isAvailable
    }

    // MARK: - SE Key Management

    /// Returns the existing SE private key, or creates one if it doesn't exist.
    private func getOrCreateSEKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        // Try to load existing key
        if let existing = try loadSEKey() {
            return existing
        }
        // Create new key in Secure Enclave
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .privateKeyUsage,
            nil
        ) else { throw SEError.keyStoreFailed }

        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            accessControl: accessControl
        )

        // This opaque CryptoKit representation is bound to this Secure Enclave.
        try records.save(key.dataRepresentation, for: .device)
        guard let reloaded = try loadSEKey(),
              reloaded.publicKey.rawRepresentation == key.publicKey.rawRepresentation else {
            throw SEError.keyStoreFailed
        }
        return reloaded
    }

    private func loadSEKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey? {
        if let current = try records.read(.device) {
            return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: current)
        }
        // Earlier releases saved the opaque representation under kSecClassKey.
        guard try records.read(.wrapped) != nil, let legacy = try records.read(.legacyDevice) else {
            return nil
        }
        return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: legacy)
    }

    // MARK: - Wrap / Unwrap Secret Key

    /// Wraps (encrypts) the Secret Key using the SE public key via ECIES.
    func wrapSecretKey(_ secretKey: Data) throws -> Data {
        guard isAvailable else { throw SEError.notAvailable }
        let seKey = try getOrCreateSEKey()
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let sharedSecret = try ephemeral.sharedSecretFromKeyAgreement(
            with: seKey.publicKey
        )
        let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data("com.knox.se-wrap".utf8),
            sharedInfo: Data(),
            outputByteCount: 32
        )
        let sealed = try AES.GCM.seal(secretKey, using: symmetricKey)
        // Store: ephemeral public key (compressed) + sealed.combined
        var wrapped = Data()
        wrapped.append(ephemeral.publicKey.compressedRepresentation)
        guard let combined = sealed.combined else { throw SEError.invalidWrappedData }
        wrapped.append(combined)
        return wrapped
    }

    /// Unwraps (decrypts) the Secret Key using the SE private key.
    func unwrapSecretKey(_ wrappedData: Data) throws -> Data {
        guard isAvailable else { throw SEError.notAvailable }
        guard let seKey = try loadSEKey() else { throw SEError.keyStoreFailed }

        // Parse: 33 bytes compressed public key + rest is sealed box
        guard wrappedData.count > 33 else { throw SEError.invalidWrappedData }
        let ephemeralPubKeyData = wrappedData.prefix(33)
        let sealedData = wrappedData.dropFirst(33)

        let ephemeralPubKey = try P256.KeyAgreement.PublicKey(
            compressedRepresentation: ephemeralPubKeyData
        )
        let sharedSecret = try seKey.sharedSecretFromKeyAgreement(
            with: ephemeralPubKey
        )
        let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data("com.knox.se-wrap".utf8),
            sharedInfo: Data(),
            outputByteCount: 32
        )
        let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
        return try AES.GCM.open(sealedBox, using: symmetricKey)
    }

    // MARK: - Errors

    enum SEError: Error, LocalizedError {
        case notAvailable
        case keyStoreFailed
        case invalidWrappedData

        var errorDescription: String? {
            switch self {
            case .notAvailable: return "Secure Enclave not available"
            case .keyStoreFailed: return "Failed to store SE key"
            case .invalidWrappedData: return "Invalid wrapped key data"
            }
        }
    }
}
