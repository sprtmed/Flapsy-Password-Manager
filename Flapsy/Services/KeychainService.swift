import Foundation
import Security
import CryptoKit
import LocalAuthentication

protocol QuickUnlocking: AnyObject {
    var available: Bool { get }
    var isEnabled: Bool { get }
    func enroll(_ key: SymmetricKey, completion: @escaping (Bool) -> Void)
    func unlock(completion: @escaping (SymmetricKey?) -> Void)
    func cancel()
    @discardableResult func disable() -> Bool
    @discardableResult func retireLegacyItem() -> Bool
}

/// The Keychain holds only a sealed vault key and an opaque Secure Enclave key
/// representation. Using the latter requires the originally enrolled fingers.
/// No software or unprotected derived-key fallback is permitted.
final class KeychainService: QuickUnlocking {
    static let shared = KeychainService()
    private let service: String
    private let preferences: UserDefaults
    private let account = "vault-quick-unlock-se-v1"
    private let legacyAccount = "vault-derived-key"
    private let enabledKey = "com.knox.biometricSEEnabled"
    private var context: LAContext?
    init(service: String = "com.knox.app", preferences: UserDefaults = .standard) {
        self.service = service
        self.preferences = preferences
    }

    var available: Bool { SecureEnclave.isAvailable && BiometricService.shared.isBiometricAvailable }
    var isEnabled: Bool { preferences.bool(forKey: enabledKey) && envelope() != nil }

    private struct Envelope: Codable {
        let deviceKey: Data
        let ephemeralPublicKey: Data
        let sealedKey: Data

        static func wrappingKey(_ shared: SharedSecret) -> SymmetricKey {
            shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("com.knox.quick-unlock.v1".utf8),
                                           sharedInfo: Data(), outputByteCount: 32)
        }

        init(key: SymmetricKey, context: LAContext) throws {
            guard key.bitCount == 256,
                  let policy = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                                [.privateKeyUsage, .biometryCurrentSet], nil)
            else { throw EncryptionError.noKeyAvailable }
            let device = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: policy,
                                                                         authenticationContext: context)
            let ephemeral = P256.KeyAgreement.PrivateKey()
            let shared = try ephemeral.sharedSecretFromKeyAgreement(with: device.publicKey)
            var bytes = key.withUnsafeBytes { Data($0) }
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            guard let box = try AES.GCM.seal(bytes, using: Self.wrappingKey(shared)).combined else {
                throw EncryptionError.encryptionFailed
            }
            deviceKey = device.dataRepresentation
            ephemeralPublicKey = ephemeral.publicKey.compressedRepresentation
            sealedKey = box
        }

        func open(context: LAContext) throws -> SymmetricKey {
            let device = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: deviceKey, authenticationContext: context)
            let peer = try P256.KeyAgreement.PublicKey(compressedRepresentation: ephemeralPublicKey)
            let shared = try device.sharedSecretFromKeyAgreement(with: peer)
            var bytes = try AES.GCM.open(AES.GCM.SealedBox(combined: sealedKey), using: Self.wrappingKey(shared))
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            guard bytes.count == 32 else { throw EncryptionError.noKeyAvailable }
            return SymmetricKey(data: bytes)
        }
    }

    // Omitting kSecAttrSynchronizable selects non-synchronizing items and
    // preserves the existing macOS Keychain implementation across upgrades.
    private func query(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: name]
    }

    private func envelope() -> Envelope? {
        var request = query(account)
        request[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(request as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(Envelope.self, from: data)
    }

    func enroll(_ key: SymmetricKey, completion: @escaping (Bool) -> Void) {
        authenticate("Enable Touch ID for your Flapsy vault") { context -> Envelope? in
            let candidate = try Envelope(key: key, context: context)
            guard try candidate.open(context: context) == key else { return nil }
            return candidate
        } completion: { [weak self] candidate in
            guard let self, let candidate, let data = try? JSONEncoder().encode(candidate) else {
                completion(false)
                return
            }
            let match = self.query(self.account)
            let fields: [String: Any] = [kSecValueData as String: data]
            var status = SecItemUpdate(match as CFDictionary, fields as CFDictionary)
            if status == errSecItemNotFound {
                status = SecItemAdd(match.merging(fields) { _, value in value } as CFDictionary, nil)
            }
            // Read back every field before retiring an older record. Do not
            // report enrollment if the system only wrote a partial record.
            guard status == errSecSuccess, let saved = self.envelope(),
                  saved.deviceKey == candidate.deviceKey,
                  saved.ephemeralPublicKey == candidate.ephemeralPublicKey,
                  saved.sealedKey == candidate.sealedKey, self.retireLegacyItem() else {
                self.preferences.removeObject(forKey: self.enabledKey)
                if status == errSecSuccess { _ = self.remove(self.account) }
                completion(false)
                return
            }
            self.preferences.set(true, forKey: self.enabledKey)
            completion(true)
        }
    }

    func unlock(completion: @escaping (SymmetricKey?) -> Void) {
        guard isEnabled, let record = envelope() else { completion(nil); return }
        authenticate("Unlock your Flapsy vault", perform: { try record.open(context: $0) }, completion: completion)
    }

    /// The same LAContext is supplied to the hardware operation. Approval of
    /// the UI prompt alone never returns a key. Cancellation invalidates both.
    private func authenticate<T>(_ reason: String, perform: @escaping (LAContext) throws -> T?,
                                 completion: @escaping (T?) -> Void) {
        cancel()
        guard available else { completion(nil); return }
        let current = LAContext()
        current.localizedFallbackTitle = ""
        context = current
        current.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { [weak self] ok, _ in
            let result = ok ? (try? perform(current)) : nil
            DispatchQueue.main.async {
                guard let self, self.context === current else { return }
                self.cancel()
                completion(result)
            }
        }
    }

    func cancel() {
        context?.invalidate()
        context = nil
    }

    private func remove(_ name: String) -> Bool {
        let status = SecItemDelete(query(name) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    @discardableResult func retireLegacyItem() -> Bool {
        preferences.removeObject(forKey: "com.knox.biometricEnabled")
        return remove(legacyAccount)
    }

    @discardableResult func disable() -> Bool {
        cancel()
        preferences.removeObject(forKey: enabledKey)
        let removed = remove(account)
        return retireLegacyItem() && removed
    }
}
