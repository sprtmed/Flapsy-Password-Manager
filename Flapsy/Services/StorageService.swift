import Foundation
import CryptoKit
import os.log

private let logger = Logger(subsystem: "com.knox.app", category: "Storage")

protocol SecretKeyStoring {
    func retrieveSecretKey() -> Data?
    @discardableResult func storeSecretKey(_ keyData: Data) -> Bool
    @discardableResult func deleteSecretKey() -> Bool
    func migrateToSecureEnclaveIfNeeded()
    var storageDescription: String { get }
}

struct VaultCredentials {
    let passwordKey: SymmetricKey
    let secret: Data?
}

struct PendingVaultKey {
    let key: SymmetricKey
    let salt: Data
    /// Only creation and v1 migration provision a new Secret Key.
    let newSecret: Data?
}

struct OpenedVault {
    let vault: VaultData
    let key: SymmetricKey
    let file: VaultFile
}

/// Credential derivation and file reads can run on a worker. Activation, saves
/// and replacement commits are serialized on the main thread, including lock.
final class StorageService {
    static let shared = StorageService(
        directory: FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Knox", isDirectory: true),
        secrets: SecretKeyService.shared
    )

    private struct ActiveVault {
        let key: SessionKey
        let version: VaultKeyVersion
        let salt: Data
        var revision: SHA256.Digest
    }

    private var active: ActiveVault?
    private let fileManager = FileManager.default
    let appSupportDirectory: URL
    let secrets: SecretKeyStoring
    private let write: (Data, URL, Bool, ((Data) throws -> Void)?) throws -> Void

    init(directory: URL, secrets: SecretKeyStoring,
         write: @escaping (Data, URL, Bool, ((Data) throws -> Void)?) throws -> Void = PrivateFile.write) {
        appSupportDirectory = directory
        self.secrets = secrets
        self.write = write
    }

    var hasKey: Bool { active != nil }
    var vaultFileURL: URL { appSupportDirectory.appendingPathComponent("vault.enc") }
    var saltFileURL: URL { appSupportDirectory.appendingPathComponent("salt.dat") }
    var vaultBackupURL: URL { appSupportDirectory.appendingPathComponent("vault.enc.bak") }
    var backupSaltURL: URL { appSupportDirectory.appendingPathComponent("vault.enc.bak.salt") }
    var vaultFilePath: String { vaultFileURL.path.replacingOccurrences(of: NSHomeDirectory(), with: "~") }
    var vaultFileExists: Bool { fileManager.fileExists(atPath: vaultFileURL.path) }

    func isProtectedDestination(_ url: URL) -> Bool {
        let path = url.standardizedFileURL.resolvingSymlinksInPath().path
        let folder = appSupportDirectory.standardizedFileURL.resolvingSymlinksInPath().path
        // Default macOS filesystems ignore case. An output path may use a
        // different spelling even after URL and symbolic link resolution.
        return path.caseInsensitiveCompare(folder) == .orderedSame ||
            path.lowercased().hasPrefix(folder.lowercased() + "/")
    }

    func readSalt() throws -> Data {
        guard fileManager.fileExists(atPath: saltFileURL.path) else { throw EncryptionError.saltMissing }
        let bytes = try Data(contentsOf: saltFileURL)
        if bytes.count == 32 { return bytes }
        guard bytes.count == 64, bytes.suffix(32).elementsEqual(SHA256.hash(data: bytes.prefix(32))) else {
            throw EncryptionError.saltCorrupted
        }
        return Data(bytes.prefix(32))
    }

    private func repairSalt(_ salt: Data) {
        let data = salt + Data(SHA256.hash(data: salt))
        guard (try? Data(contentsOf: saltFileURL)) != data else { return }
        do {
            try write(data, saltFileURL, true, nil)
        } catch {
            // The authenticated FLPV header is authoritative after the rename.
            logger.warning("Salt mirror unavailable. Will retry after the next unlock or save.")
        }
    }

    private func readFile() throws -> VaultFile {
        try VaultFile(Data(contentsOf: vaultFileURL), legacySalt: readSalt)
    }

    private func credentials(for file: VaultFile, password: String, recovered: Data? = nil) throws -> VaultCredentials {
        let secret = file.version == .v2 ? (recovered ?? secrets.retrieveSecretKey()) : nil
        if file.version == .v2 && secret?.count != SecretKeyService.keyLength {
            throw EncryptionError.secretKeyMissing
        }
        guard let key = EncryptionService.deriveKeyStandalone(from: password, salt: file.salt,
                                                              version: file.version, secretKey: secret) else {
            throw EncryptionError.keyDerivationFailed
        }
        return VaultCredentials(passwordKey: key, secret: secret)
    }

    func credentials(password: String, recovered: Data? = nil) throws -> VaultCredentials {
        try credentials(for: readFile(), password: password, recovered: recovered)
    }

    func accepts(_ credentials: VaultCredentials) -> Bool {
        guard let active else { return false }
        return active.key.value == credentials.passwordKey
    }

    func open(masterPassword: String, recovered: Data? = nil) throws -> OpenedVault {
        let file = try readFile()
        if recovered != nil && file.version != .v2 { throw EncryptionError.invalidPassword }
        let key = try credentials(for: file, password: masterPassword, recovered: recovered).passwordKey
        return OpenedVault(vault: try file.open(using: key), key: key, file: file)
    }

    func open(quickUnlockKey key: SymmetricKey) throws -> OpenedVault {
        guard key.bitCount == 256 else { throw EncryptionError.invalidPassword }
        let file = try readFile()
        guard file.version == .v2 else { throw EncryptionError.invalidPassword }
        return OpenedVault(vault: try file.open(using: key), key: key, file: file)
    }

    func activate(_ opened: OpenedVault) throws {
        precondition(Thread.isMainThread)
        let revision = opened.file.revision
        guard try readFile().revision == revision else { throw EncryptionError.vaultChanged }
        // Older versions could create a 0755 vault directory. Tighten it
        // after authentication even if the session never edits a record.
        try PrivateFile.prepareDirectory(appSupportDirectory)
        active = ActiveVault(key: SessionKey(opened.key), version: opened.file.version,
                             salt: opened.file.salt, revision: revision)
        repairSalt(opened.file.salt)
    }

    func prepareKey(password: String, keeping secret: Data? = nil) throws -> PendingVaultKey {
        let salt = EncryptionService.shared.generateSalt(byteCount: 32)
        let secretKey = secret ?? SecretKeyService.shared.generateSecretKey()
        guard let key = EncryptionService.deriveKeyV2Standalone(from: password, salt: salt, secretKey: secretKey) else {
            throw EncryptionError.keyDerivationFailed
        }
        return PendingVaultKey(key: key, salt: salt, newSecret: secret == nil ? secretKey : nil)
    }

    /// The old ciphertext, old salt and session key stay usable until the one
    /// atomic commit. There is no fallible step between commit and activation.
    func commit(_ pending: PendingVaultKey, vault: VaultData, creating: Bool = false) throws {
        precondition(Thread.isMainThread)
        try PrivateFile.prepareDirectory(appSupportDirectory)
        guard creating ? (!vaultFileExists && active == nil) : active != nil else {
            throw EncryptionError.vaultChanged
        }
        guard pending.newSecret == nil || creating || active?.version == .v1 else {
            throw EncryptionError.vaultChanged
        }
        let data = try VaultFile.encode(vault, using: pending.key, salt: pending.salt, version: .v2)
        let next = ActiveVault(key: SessionKey(pending.key), version: .v2, salt: pending.salt,
                               revision: SHA256.hash(data: data))
        var priorSecret: Data?
        var attemptedStore = false
        do {
            try install(data, replacing: active?.revision) { [secrets] staged in
                let check = try VaultFile(staged) { throw EncryptionError.integrityCheckFailed }
                guard check.salt == pending.salt, check.version == .v2 else {
                    throw EncryptionError.integrityCheckFailed
                }
                _ = try check.open(using: pending.key)
                // No key-store change until the staged file has authenticated.
                if let secret = pending.newSecret {
                    priorSecret = secrets.retrieveSecretKey()
                    attemptedStore = true
                    guard secrets.storeSecretKey(secret), secrets.retrieveSecretKey() == secret else {
                        throw EncryptionError.secretKeyStorageFailed
                    }
                }
            }
        } catch {
            // A failed rename after successful provisioning must not strand
            // the new key or remove an unrelated value written by another app.
            if attemptedStore, let candidate = pending.newSecret, secrets.retrieveSecretKey() == candidate {
                let restored = priorSecret.map { secrets.storeSecretKey($0) } ?? secrets.deleteSecretKey()
                if !restored { throw EncryptionError.secretKeyStorageFailed }
            }
            throw error
        }
        active = next
        repairSalt(pending.salt)
    }

    func saveVault(_ vault: VaultData) throws {
        precondition(Thread.isMainThread)
        guard var current = active else { throw EncryptionError.noKeyAvailable }
        let data = try VaultFile.encode(vault, using: current.key.value, salt: current.salt, version: current.version)
        try PrivateFile.prepareDirectory(appSupportDirectory)
        try install(data, replacing: current.revision)
        current.revision = SHA256.hash(data: data)
        active = current
        repairSalt(current.salt)
    }

    private func install(_ data: Data, replacing revision: SHA256.Digest?,
                         verify: ((Data) throws -> Void)? = nil) throws {
        if let revision {
            let previous = try Data(contentsOf: vaultFileURL)
            guard SHA256.hash(data: previous) == revision else { throw EncryptionError.vaultChanged }
            // A headerless v1 file depends on its original salt. Save it before
            // changing salt.dat, so this rolling copy works after migration.
            if !previous.starts(with: "FLPV".utf8) {
                try write(try readSalt(), backupSaltURL, true, { _ in })
            }
            try write(previous, vaultBackupURL, true, { _ in })
        }
        try write(data, vaultFileURL, revision != nil) { [vaultFileURL] staged in
            try verify?(staged)
            if let revision {
                // Check again after staging and any potentially slow Keychain
                // work. A different vault on disk must not be overwritten.
                guard SHA256.hash(data: try Data(contentsOf: vaultFileURL)) == revision else {
                    throw EncryptionError.vaultChanged
                }
            }
        }
    }

    func lockVault() {
        precondition(Thread.isMainThread)
        active = nil
    }

    /// Start Fresh retains a distinct encrypted copy, including the sidecar for
    /// legacy headerless vaults. Later auto-saves never replace this archive.
    /// Throws before removing the active vault. After removal, report any
    /// incomplete cleanup separately so the UI can leave the old session.
    func deleteVaultFiles(keepArchive: Bool) throws -> Bool {
        precondition(Thread.isMainThread)
        let revision: SHA256.Digest
        if keepArchive {
            try PrivateFile.prepareDirectory(appSupportDirectory)
            let folder = appSupportDirectory.appendingPathComponent("Recovery-\(UUID().uuidString)")
            try PrivateFile.prepareDirectory(folder)
            let original = try Data(contentsOf: vaultFileURL)
            revision = SHA256.hash(data: original)
            try write(original, folder.appendingPathComponent("vault.enc"), false, { _ in })
            if fileManager.fileExists(atPath: saltFileURL.path) {
                try write(Data(contentsOf: saltFileURL), folder.appendingPathComponent("salt.dat"), false, { _ in })
            } else if !original.starts(with: "FLPV".utf8) {
                throw EncryptionError.saltMissing
            }
        } else {
            guard let active else { throw EncryptionError.noKeyAvailable }
            revision = active.revision
        }
        guard SHA256.hash(data: try Data(contentsOf: vaultFileURL)) == revision else {
            throw EncryptionError.vaultChanged
        }
        try PrivateFile.remove(vaultFileURL)
        lockVault()
        var cleaned = true
        for url in [saltFileURL, vaultBackupURL, backupSaltURL] {
            do { try PrivateFile.remove(url, ifPresent: true) }
            catch { cleaned = false }
        }
        return secrets.deleteSecretKey() && cleaned
    }
}
