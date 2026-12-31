import XCTest
import CryptoKit

@MainActor
final class RecoveryTests: XCTestCase {
    func testReadOnlySessionPreservesRecoveryCopyAndImmediateLockSavesChanges() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.items = [TestVault.login()]
        f.model.lock()
        let current = try Data(contentsOf: f.storage.vaultFileURL)
        let previous = try Data(contentsOf: f.storage.vaultBackupURL)
        try FileManager.default.setAttributes([.posixPermissions: 0o755],
                                              ofItemAtPath: f.storage.appSupportDirectory.path)
        XCTAssertEqual(try mode(f.storage.appSupportDirectory), 0o755)
        try await f.unlock()
        XCTAssertEqual(try mode(f.storage.appSupportDirectory), 0o700)
        XCTAssertEqual(f.model.items.count, 1)
        f.settings.isWindowPinned.toggle()
        try await Task.sleep(nanoseconds: 750_000_000)
        f.model.lock()
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultFileURL), current)
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultBackupURL), previous)
        try await f.unlock()
        f.settings.autoLockMinutes = 3
        f.model.lock()
        let reopened = try f.storage.open(masterPassword: f.master)
        XCTAssertEqual(reopened.vault.settings.autoLockMinutes, 3)
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultBackupURL), current)
    }

    func testEmergencyKitRequiresCompleteCanonicalEncoding() throws {
        let bytes = Data((0..<16).map { UInt8($0 * 7 + 1) })
        let kit = SecretKeyService.formatForDisplay(bytes)
        XCTAssertEqual(SecretKeyService.parseFromDisplay(kit.lowercased()), bytes)
        XCTAssertEqual(SecretKeyService.parseFromDisplay(kit.replacingOccurrences(of: "-", with: " ")), bytes)
        XCTAssertNil(SecretKeyService.parseFromDisplay(String(kit.dropLast())))
        XCTAssertNil(SecretKeyService.parseFromDisplay(kit + "A"))
        XCTAssertNil(SecretKeyService.parseFromDisplay(""))
    }

    func testFreshVaultHasPrivateFilesAndAuthenticatedHeader() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.items = [TestVault.login()]
        XCTAssertTrue(f.model.persistVault())
        let raw = try Data(contentsOf: f.storage.vaultFileURL)
        let key = try f.storage.credentials(password: f.master).passwordKey
        XCTAssertEqual(key.bitCount, 256)
        XCTAssertEqual(f.secrets.value?.count, 16)
        XCTAssertTrue(HMAC<SHA256>.isValidAuthenticationCode(raw.suffix(32), authenticating: raw.dropLast(32),
                                                               using: EncryptionService.hmacKey(for: key)))
        XCTAssertEqual(Data(raw[8..<40]), try f.storage.readSalt())
        XCTAssertEqual(try mode(f.storage.appSupportDirectory), 0o700)
        for file in [f.storage.vaultFileURL, f.storage.vaultBackupURL, f.storage.saltFileURL] {
            XCTAssertEqual(try mode(file), 0o600)
        }
        f.model.lock()
        XCTAssertFalse(f.storage.hasKey)
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
        XCTAssertEqual(f.model.items.count, 1)
    }

    func testFailedFinalWriteLeavesOriginalPasswordSaltAndSessionIntact() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.items = [TestVault.login()]
        XCTAssertTrue(f.model.persistVault())
        let before = try Data(contentsOf: f.storage.vaultFileURL)
        let salt = try f.storage.readSalt()
        f.fault.filename = "vault.enc"
        try await f.change(to: " new password \(UUID().uuidString) ")
        XCTAssertFalse(f.model.changePasswordSuccess)
        XCTAssertFalse(f.model.changePasswordError.isEmpty)
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultFileURL), before)
        XCTAssertEqual(try f.storage.readSalt(), salt)
        XCTAssertTrue(f.storage.accepts(try f.storage.credentials(password: f.master)))
        let staged = try FileManager.default.contentsOfDirectory(atPath: f.storage.appSupportDirectory.path)
        XCTAssertFalse(staged.contains { $0.hasSuffix(".tmp") })
        f.fault.filename = nil
        f.model.lock()
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
        XCTAssertEqual(f.model.items.count, 1)
    }

    func testFailingSaltMirrorUsesCommittedHeaderAndRepairsOnRestart() async throws {
        let f = try TestVault()
        try await f.create()
        let previous = try f.storage.readSalt()
        f.fault.filename = "salt.dat"
        let newPassword = "  new passphrase \(UUID().uuidString)  "
        try await f.change(to: newPassword)
        XCTAssertTrue(f.model.changePasswordSuccess, f.model.changePasswordError)
        f.model.lock()
        XCTAssertEqual(try f.storage.readSalt(), previous)
        let restarted = StorageService(directory: f.storage.appSupportDirectory, secrets: f.secrets)
        let opened = try restarted.open(masterPassword: newPassword)
        XCTAssertNotEqual(opened.file.salt, previous)
        try restarted.activate(opened)
        XCTAssertEqual(try restarted.readSalt(), opened.file.salt)
        restarted.lockVault()
    }

    func testFailedBackupCannotOverwritePriorVaultOrRollingCopy() async throws {
        let f = try TestVault()
        try await f.create()
        XCTAssertTrue(f.model.persistVault())
        let current = try Data(contentsOf: f.storage.vaultFileURL)
        let copy = try Data(contentsOf: f.storage.vaultBackupURL)
        f.fault.filename = "vault.enc.bak"
        f.model.tasks = [TodoTask(text: "unsaved")]
        XCTAssertFalse(f.model.persistVault())
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultFileURL), current)
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultBackupURL), copy)
    }

    func testNoSilentOverwriteWhenVaultChangesOutsideSession() async throws {
        let f = try TestVault()
        try await f.create()
        let copy = try Data(contentsOf: f.storage.vaultFileURL)
        XCTAssertTrue(f.model.persistVault())
        try PrivateFile.write(copy, to: f.storage.vaultFileURL)
        XCTAssertThrowsError(try f.storage.saveVault(.empty)) { error in
            XCTAssertEqual(error as? EncryptionError, .vaultChanged)
        }
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultFileURL), copy)
    }

    func testEmergencyKitRecoveryReportsStorageFailureAndCanRetry() async throws {
        let f = try TestVault()
        try await f.create()
        let secret = try XCTUnwrap(f.secrets.value)
        f.model.tasks = [TodoTask(text: "retained")]
        f.model.lock()
        f.secrets.value = nil
        try await f.unlock()
        XCTAssertTrue(f.model.needsSecretKeyRecovery)
        XCTAssertEqual(f.model.retry.attempts, 0)
        for refused in [true, false] {
            f.secrets.refuseStorage = refused
            f.model.masterPasswordInput = f.master
            f.model.secretKeyRecoveryInput = SecretKeyService.formatForDisplay(secret)
            f.model.unlockWithRecoveredSecretKey()
            try await eventually { !f.model.isLoading }
            XCTAssertTrue(f.model.isUnlocked)
            XCTAssertEqual(f.model.tasks.count, 1)
            XCTAssertEqual(!f.model.securityNotice.isEmpty, refused)
            XCTAssertEqual(f.model.secretStorageDescription, refused ? "Not saved" : "Test store")
            XCTAssertEqual(f.secrets.value == nil, refused)
            f.model.lock()
        }
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
    }

    func testQuickUnlockWithMissingSecretCanRestoreFromKit() async throws {
        let f = try TestVault()
        try await f.create()
        let key = try XCTUnwrap(f.secrets.value)
        try await f.approve(.enroll)
        f.model.lock()
        f.secrets.value = nil
        f.model.attemptBiometricUnlock()
        XCTAssertTrue(f.model.isUnlocked)
        XCTAssertTrue(f.model.needsKeyStorageRetry)
        XCTAssertFalse(f.model.securityNotice.isEmpty)
        f.model.requestApproval(.retryKeyStorage)
        f.model.secretKeyRecoveryInput = SecretKeyService.formatForDisplay(key)
        f.model.reauthPassword = f.master
        f.model.confirmReauth()
        try await eventually { !f.model.isReauthenticating }
        XCTAssertFalse(f.model.needsKeyStorageRetry)
        XCTAssertEqual(f.secrets.value, key)
        f.model.lock()
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
    }

    func testRetryAfterRecoveryRequiresBothCredentialsAndReadback() async throws {
        let f = try TestVault()
        try await f.create()
        let key = try XCTUnwrap(f.secrets.value)
        let kit = SecretKeyService.formatForDisplay(key)
        f.model.lock()
        f.secrets.value = nil
        f.secrets.refuseStorage = true
        f.model.secretKeyRecoveryInput = kit
        f.model.masterPasswordInput = f.master
        f.model.unlockWithRecoveredSecretKey()
        try await eventually { !f.model.isLoading }
        XCTAssertTrue(f.model.needsKeyStorageRetry)
        XCTAssertTrue(f.model.secretKeyRecoveryInput.isEmpty)
        f.model.requestApproval(.retryKeyStorage)
        f.model.secretKeyRecoveryInput = kit
        f.model.cancelReauth()
        XCTAssertTrue(f.model.secretKeyRecoveryInput.isEmpty)
        for refuse in [true, false] {
            f.secrets.refuseStorage = refuse
            f.model.requestApproval(.retryKeyStorage)
            f.model.secretKeyRecoveryInput = kit
            f.model.reauthPassword = f.master
            f.model.confirmReauth()
            try await eventually { !f.model.isReauthenticating }
            XCTAssertEqual(f.model.needsKeyStorageRetry, refuse)
            XCTAssertTrue(f.model.secretKeyRecoveryInput.isEmpty)
            XCTAssertTrue(f.model.reauthPassword.isEmpty)
        }
        XCTAssertEqual(f.secrets.value, key)
        f.model.lock()
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
        XCTAssertFalse(f.model.needsKeyStorageRetry)
    }

    func testStartFreshPreservesIndependentArchiveAndAbortsIfCopyFails() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.lock()
        let original = try Data(contentsOf: f.storage.vaultFileURL)
        f.fault.filename = "vault.enc"
        for fail in [true, false] {
            if !fail { f.fault.filename = nil }
            f.model.showStartFreshConfirmation = true
            f.model.startFreshConfirmText = "DESTROY"
            f.model.startFresh()
            XCTAssertEqual(f.storage.vaultFileExists, fail)
            XCTAssertEqual(f.secrets.value != nil, fail)
        }
        try await f.create()
        f.model.lock()
        let dirs = try FileManager.default.contentsOfDirectory(at: f.storage.appSupportDirectory,
                                                               includingPropertiesForKeys: nil)
        let copies = dirs.filter { $0.lastPathComponent.hasPrefix("Recovery-") }
            .compactMap { try? Data(contentsOf: $0.appendingPathComponent("vault.enc")) }
        XCTAssertEqual(copies, [original])
    }
}

func mode(_ url: URL) throws -> Int {
    let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
    if attributes[.type] as? FileAttributeType == .typeRegular {
        let key = URLResourceKey.volumeSupportsFileProtectionKey
        let volume = try url.resourceValues(forKeys: [key])
        if try XCTUnwrap(volume.allValues[key] as? Bool) {
            XCTAssertEqual(attributes[.protectionKey] as? FileProtectionType, .complete)
        }
    }
    return try XCTUnwrap(attributes[.posixPermissions] as? NSNumber).intValue
}
