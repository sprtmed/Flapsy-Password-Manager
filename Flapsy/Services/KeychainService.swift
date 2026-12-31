import Foundation
import Security
import CryptoKit
import LocalAuthentication

protocol QuickUnlocking: AnyObject {
    var available: Bool { get }
    var isEnabled: Bool { get }
    var lastIssue: QuickUnlockIssue? { get }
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
    private let store: QuickUnlockStore
    private let preferences: UserDefaults
    private let enabledKey = "com.knox.biometricSEEnabled"
    private var context: LAContext?
    private(set) var lastIssue: QuickUnlockIssue?

    init(service: String = "com.knox.app", preferences: UserDefaults = .standard,
         operations: QuickUnlockStore.Operations = .system) {
        store = QuickUnlockStore(service: service, operations: operations)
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

    private func envelope() -> Envelope? {
        guard let data = try? store.envelope() else { return nil }
        return try? JSONDecoder().decode(Envelope.self, from: data)
    }

    func enroll(_ key: SymmetricKey, completion: @escaping (Bool) -> Void) {
        // The caller has just verified the master password. Resolve any
        // legacy record before asking for a fingerprint or saving a new one.
        // A missing legacy record must never roll back a verified enrollment.
        cancel()
        guard retireLegacyItem() else { completion(false); return }
        authenticate("Enable Touch ID for your Flapsy vault") { context -> Envelope? in
            let candidate = try Envelope(key: key, context: context)
            guard try candidate.open(context: context) == key else { return nil }
            return candidate
        } completion: { [weak self] candidate in
            guard let self, let candidate else { completion(false); return }
            do {
                try self.store.save(JSONEncoder().encode(candidate))
                self.preferences.set(true, forKey: self.enabledKey)
                completion(true)
            } catch {
                self.lastIssue = error as? QuickUnlockIssue ?? .verification
                self.preferences.removeObject(forKey: self.enabledKey)
                completion(false)
            }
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
        lastIssue = nil
        guard available else { lastIssue = .unavailable; completion(nil); return }
        let current = LAContext()
        current.localizedFallbackTitle = ""
        context = current
        current.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { [weak self] ok, error in
            let result = ok ? (try? perform(current)) : nil
            let code = (error as? LAError)?.code
            let cancelled = code == .userCancel || code == .appCancel || code == .systemCancel
            DispatchQueue.main.async {
                guard let self, self.context === current else { return }
                self.cancel()
                if result == nil { self.lastIssue = ok ? .hardware : (cancelled ? .cancelled : .authentication) }
                completion(result)
            }
        }
    }

    func cancel() {
        context?.invalidate()
        context = nil
    }

    @discardableResult func retireLegacyItem() -> Bool {
        preferences.removeObject(forKey: "com.knox.biometricEnabled")
        lastIssue = nil
        do {
            try store.retireLegacy()
            return true
        } catch {
            lastIssue = error as? QuickUnlockIssue ?? .verification
            return false
        }
    }

    @discardableResult func disable() -> Bool {
        cancel()
        preferences.removeObject(forKey: enabledKey)
        let legacyRemoved = retireLegacyItem()
        do {
            try store.removeCurrent()
            return legacyRemoved
        } catch {
            lastIssue = error as? QuickUnlockIssue ?? .verification
            return false
        }
    }
}
