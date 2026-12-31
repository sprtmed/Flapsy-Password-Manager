import XCTest
import CryptoKit

@MainActor
final class SafetyTests: XCTestCase {
    func testOwnerOnlyWriterRetainsCompleteProtectionOrAbortsOnDenial() throws {
        let manager = FileManager.default
        let root = manager.temporaryDirectory.appendingPathComponent("Flapsy-Protection-\(UUID())")
        try PrivateFile.prepareDirectory(root)
        defer { try? manager.removeItem(at: root) }
        let control = root.appendingPathComponent("foundation-control")
        let target = root.appendingPathComponent("test-file")
        let marker = Data("private output".utf8)
        let key = URLResourceKey.volumeSupportsFileProtectionKey
        let volume = try root.resourceValues(forKeys: [key])
        let supported = try XCTUnwrap(volume.allValues[key] as? Bool)
        if supported {
            do {
                try marker.write(to: control, options: [.withoutOverwriting, .completeFileProtection])
                XCTAssertEqual(try manager.attributesOfItem(atPath: control.path)[.protectionKey]
                               as? FileProtectionType, .complete)
            } catch CocoaError.fileWriteNoPermission {
                // macOS denies Complete File Protection while locked. The
                // app must leave the previous destination and no temporary file.
                let previous = Data("ordinary test marker".utf8)
                try previous.write(to: target)
                let names = try manager.contentsOfDirectory(atPath: root.path)
                XCTAssertThrowsError(try PrivateFile.write(marker, to: target))
                XCTAssertEqual(try Data(contentsOf: target), previous)
                XCTAssertEqual(Set(try manager.contentsOfDirectory(atPath: root.path)), Set(names))
                return
            }
        }
        try PrivateFile.write(marker, to: target)
        XCTAssertEqual(try mode(target), 0o600)
        XCTAssertEqual(try Data(contentsOf: target), marker)
    }

    func testNoReplaceAndVerificationErrorsLeaveDestinationUnchanged() throws {
        let f = try TestVault()
        let prior = Data("previous value".utf8)
        let next = Data("pending value".utf8)
        try PrivateFile.write(prior, to: f.archive)
        XCTAssertThrowsError(try PrivateFile.write(next, to: f.archive, replace: false))
        XCTAssertEqual(try Data(contentsOf: f.archive), prior)
        XCTAssertThrowsError(try PrivateFile.write(next, to: f.archive) { bytes in
            XCTAssertEqual(bytes, next)
            XCTAssertEqual(try Data(contentsOf: f.archive), prior)
            throw CocoaError(.fileWriteOutOfSpace)
        })
        XCTAssertEqual(try Data(contentsOf: f.archive), prior)
        XCTAssertEqual(try mode(f.archive), 0o600)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: f.directory.path), ["fixture.knox"])
    }

    func testVaultFolderRejectsSymbolicLinkAndExportRefusesLiveStorage() async throws {
        let f = try TestVault()
        try await f.create()
        let alias = f.directory.appendingPathComponent("alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: f.storage.appSupportDirectory)
        XCTAssertThrowsError(try PrivateFile.prepareDirectory(alias))
        let aliasTarget = alias.appendingPathComponent("vault.enc")
        XCTAssertTrue(f.storage.isProtectedDestination(aliasTarget))
        f.model.items = [TestVault.login()]
        XCTAssertTrue(f.model.persistVault())
        let before = try Data(contentsOf: f.storage.vaultFileURL)
        f.model.chooseExportFile = { _ in aliasTarget }
        f.beginExport(master: f.master, backup: f.backupPassword)
        try await eventually { !f.model.isExporting }
        XCTAssertFalse(f.model.exportError.isEmpty)
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultFileURL), before)
    }

    func testNewVaultRequiresDurableSecretStorageAndVerifiedCiphertext() async throws {
        let f = try TestVault()
        for failStore in [true, false] {
            f.secrets.refuseStorage = failStore
            f.fault.filename = failStore ? nil : "vault.enc"
            f.model.setupPassword = f.master
            f.model.setupConfirm = f.master
            f.model.createMasterPassword()
            try await eventually { !f.model.isLoading }
            XCTAssertFalse(f.storage.vaultFileExists)
            XCTAssertNil(f.secrets.value)
            XCTAssertFalse(f.storage.hasKey)
            XCTAssertFalse(f.model.isUnlocked)
            XCTAssertFalse(f.model.showSecretKey)
            XCTAssertFalse(f.model.setupError.isEmpty)
        }
        f.fault.filename = nil
        try await f.create()
        f.model.lock()
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
    }

    func testFailedCommitAfterProvisioningClearsNewKeyOrRestoresPreviousValue() throws {
        for prior in [nil, Data(repeating: 47, count: SecretKeyService.keyLength)] {
            let f = try TestVault()
            f.secrets.value = prior
            f.fault.filename = "vault.enc"
            f.fault.failAfterVerification = true
            let candidate = try f.storage.prepareKey(password: f.master)
            XCTAssertThrowsError(try f.storage.commit(candidate, vault: .empty, creating: true))
            XCTAssertTrue(f.secrets.value == prior)
            XCTAssertFalse(f.storage.hasKey)
            XCTAssertFalse(f.storage.vaultFileExists)
        }
    }

    func testLockDuringSetupAndPasswordChangeInvalidatesWorker() async throws {
        let f = try TestVault()
        f.model.setupPassword = f.master
        f.model.setupConfirm = f.master
        f.model.createMasterPassword()
        XCTAssertTrue(f.model.isLoading)
        f.model.lock()
        XCTAssertFalse(f.model.isLoading)
        try await f.create()
        let before = try Data(contentsOf: f.storage.vaultFileURL)
        f.model.changeOldPassword = f.master
        f.model.changeNewPassword = f.backupPassword
        f.model.changeConfirmPassword = f.backupPassword
        f.model.changePassword()
        XCTAssertTrue(f.model.isChangingPassword)
        f.model.lock()
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
        XCTAssertFalse(f.model.showSecretKey)
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultFileURL), before)
    }

    func testLockDuringRecoveryCannotRestoreKeyOrReopenSession() async throws {
        let f = try TestVault()
        try await f.create()
        let kit = SecretKeyService.formatForDisplay(try XCTUnwrap(f.secrets.value))
        f.model.lock()
        f.secrets.value = nil
        f.model.masterPasswordInput = f.master
        f.model.secretKeyRecoveryInput = kit
        f.model.unlockWithRecoveredSecretKey()
        XCTAssertTrue(f.model.isLoading)
        f.model.lock()
        XCTAssertTrue(f.model.secretKeyRecoveryInput.isEmpty && f.model.masterPasswordInput.isEmpty)
        // Let real derivation finish while the model remains locked.
        try await Task.sleep(nanoseconds: 2_500_000_000)
        XCTAssertNil(f.secrets.value)
        XCTAssertFalse(f.storage.hasKey || f.model.isUnlocked)
    }

    func testCorruptSaltHeaderAndUnknownVersionAreReportedAsFileErrors() throws {
        let f = try TestVault()
        try PrivateFile.prepareDirectory(f.storage.appSupportDirectory)
        try PrivateFile.write(Data(repeating: 1, count: 64), to: f.storage.saltFileURL)
        XCTAssertThrowsError(try f.storage.readSalt()) { error in
            XCTAssertEqual(error as? EncryptionError, .saltCorrupted)
        }
        let incomplete = Data("FLPV".utf8)
        XCTAssertThrowsError(try VaultFile(incomplete, legacySalt: f.storage.readSalt)) { error in
            XCTAssertEqual(error as? EncryptionError, .integrityCheckFailed)
        }
        let future = incomplete + Data([0, 0, 0, 99]) + Data(repeating: 0, count: 100)
        XCTAssertThrowsError(try VaultFile(future, legacySalt: f.storage.readSalt)) { error in
            XCTAssertEqual(error as? EncryptionError, .unsupportedVaultVersion(99))
        }
        XCTAssertEqual(f.model.retry.attempts, 0)
    }

    func testResetRequiresConfirmationAndLeavesVaultIfCancelled() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.showResetConfirmation = true
        f.model.resetConfirmText = "DELETE"
        f.model.resetVault()
        XCTAssertEqual(f.model.pendingApproval, .erase)
        f.model.cancelReauth()
        XCTAssertTrue(f.storage.vaultFileExists && f.model.isUnlocked)
        f.model.resetVault()
        f.model.reauthPassword = f.master
        f.model.confirmReauth()
        try await eventually { !f.model.isReauthenticating }
        XCTAssertFalse(f.storage.vaultFileExists || f.storage.hasKey || f.model.isUnlocked)
        XCTAssertNil(f.secrets.value)
        XCTAssertEqual(f.model.currentScreen, .setup)
        XCTAssertTrue(f.model.securityNotice.isEmpty)
    }

    func testResetReportsPartialCleanupAndEndsTheSession() async throws {
        let f = try TestVault()
        try await f.create()
        f.secrets.refuseRemoval = true
        f.model.showResetConfirmation = true
        f.model.resetConfirmText = "DELETE"
        f.model.resetVault()
        f.model.reauthPassword = f.master
        f.model.confirmReauth()
        try await eventually { !f.model.isReauthenticating }
        XCTAssertFalse(f.storage.vaultFileExists || f.storage.hasKey || f.model.isUnlocked)
        XCTAssertNotNil(f.secrets.value)
        XCTAssertEqual(f.model.currentScreen, .setup)
        XCTAssertTrue(f.model.securityNotice.contains("Keychain"))
    }

    func testResetNeverRecursesIntoUnexpectedSidecarDirectory() async throws {
        let f = try TestVault()
        try await f.create()
        let directory = f.storage.backupSaltURL
        try PrivateFile.prepareDirectory(directory)
        let unrelated = directory.appendingPathComponent("unrelated")
        try PrivateFile.write(Data("keep".utf8), to: unrelated)
        XCTAssertFalse(try f.storage.deleteVaultFiles(keepArchive: false))
        XCTAssertEqual(try Data(contentsOf: unrelated), Data("keep".utf8))
        XCTAssertNil(f.secrets.value)
    }

    func testResetRefusesToRemoveAChangedVault() async throws {
        let f = try TestVault()
        try await f.create()
        let replacement = Data("replacement vault".utf8)
        try PrivateFile.write(replacement, to: f.storage.vaultFileURL)
        XCTAssertThrowsError(try f.storage.deleteVaultFiles(keepArchive: false)) { error in
            XCTAssertEqual(error as? EncryptionError, .vaultChanged)
        }
        XCTAssertEqual(try Data(contentsOf: f.storage.vaultFileURL), replacement)
        XCTAssertNotNil(f.secrets.value)
    }
}
