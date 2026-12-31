import XCTest
import AppKit

@MainActor
final class AccessTests: XCTestCase {
    func testV2FailureAndRecoverySharePersistentRetryState() async throws {
        let f = try TestVault()
        try await f.create()
        let kit = SecretKeyService.formatForDisplay(try XCTUnwrap(f.secrets.value))
        f.model.lock()
        try await f.unlock("mistyped test passphrase")
        XCTAssertFalse(f.model.isUnlocked)
        XCTAssertEqual(RetryState(f.defaults).attempts, 1)
        f.secrets.value = nil
        f.model.masterPasswordInput = "mistyped fixture"
        f.model.secretKeyRecoveryInput = kit
        f.model.unlockWithRecoveredSecretKey()
        try await eventually { !f.model.isLoading }
        XCTAssertEqual(RetryState(f.defaults).attempts, 2)
        // Seed an existing delay to exercise restart, without guessing passwords.
        f.model.retry.recordFailure()
        let restarted = VaultViewModel(storage: f.storage, quickUnlock: f.quick, clipboard: f.clipboard,
                                       preferences: f.defaults)
        XCTAssertTrue(restarted.isLockedOut)
        restarted.masterPasswordInput = f.master
        restarted.secretKeyRecoveryInput = kit
        restarted.unlockWithRecoveredSecretKey()
        XCTAssertFalse(restarted.isLoading)
        XCTAssertFalse(restarted.isUnlocked)
        try await eventually(timeout: 4) { !restarted.isLockedOut }
        restarted.unlockWithRecoveredSecretKey()
        try await eventually { !restarted.isLoading }
        XCTAssertTrue(restarted.isUnlocked)
        XCTAssertEqual(RetryState(f.defaults).attempts, 0)
        restarted.lock()
    }

    func testLockDismissesEmergencyKitAndRetainedState() async throws {
        let f = try TestVault()
        try await f.create(keepOverlay: true)
        let model = f.model
        XCTAssertTrue(model.showSecretKey)
        XCTAssertFalse(model.displayedSecretKey.isEmpty)
        let timer = try XCTUnwrap(model.revealTimer)
        XCTAssertGreaterThan(timer.fireDate.timeIntervalSinceNow, 110)
        XCTAssertLessThanOrEqual(timer.fireDate.timeIntervalSinceNow, 120)
        let samples = [TestVault.login(), TestVault.login()]
        model.items = samples
        model.recomputeHealth()
        XCTAssertFalse(model.reusedPasswordGroups.isEmpty)
        XCTAssertFalse(model.duplicateLoginGroups.isEmpty)
        model.importPreview = ImportService.ImportResult(items: samples)
        model.showImportPreview = true
        model.newTaskText = "draft"
        model.editCardHolder = "demo"
        model.copySecretKey()
        XCTAssertNotNil(f.board.string(forType: .string))
        model.lock()
        XCTAssertFalse(model.isUnlocked)
        XCTAssertEqual(model.currentScreen, .lock)
        XCTAssertFalse(timer.isValid)
        XCTAssertFalse(model.showSecretKey)
        XCTAssertTrue(model.displayedSecretKey.isEmpty)
        XCTAssertTrue(model.newTaskText.isEmpty && model.editCardHolder.isEmpty)
        XCTAssertTrue(model.reusedPasswordGroups.isEmpty && model.duplicateLoginGroups.isEmpty)
        XCTAssertNil(model.importPreview)
        XCTAssertFalse(model.showImportPreview)
        XCTAssertTrue(model.items.isEmpty && model.tasks.isEmpty && model.notes.isEmpty)
        XCTAssertNil(f.board.string(forType: .string))
        model.copySecretKey()
        XCTAssertNil(f.board.string(forType: .string))
    }

    func testInitialKitExpiresWithoutConfirmingThatItWasSaved() async throws {
        let f = try TestVault()
        try await f.create(keepOverlay: true)
        let timer = try XCTUnwrap(f.model.revealTimer)
        timer.fire()
        XCTAssertFalse(f.model.showSecretKey || f.model.isInitialSecretDisplay)
        XCTAssertNil(f.model.revealTimer)
        XCTAssertTrue(f.model.displayedSecretKey.isEmpty)
        XCTAssertTrue(f.model.securityNotice.contains("Settings"))
        f.model.copySecretKey()
        XCTAssertNil(f.board.string(forType: .string))
    }

    func testHidingCancelsPendingRevealAndClearsRecoveryInput() async throws {
        let f = try TestVault()
        try await f.create(keepOverlay: true)
        f.model.hideRecoveryInformation()
        XCTAssertFalse(f.model.showSecretKey)
        XCTAssertTrue(f.model.displayedSecretKey.isEmpty)
        f.model.requestApproval(.revealSecret)
        f.model.reauthPassword = f.master
        f.model.confirmReauth()
        f.model.hideRecoveryInformation()
        XCTAssertNil(f.model.authorizationID)
        XCTAssertNil(f.model.pendingApproval)
        XCTAssertFalse(f.model.showReauthPrompt)
        try await f.approve(.disableEditCheck)
        XCTAssertFalse(f.model.showSecretKey)
        f.model.lock()
        f.model.secretKeyRecoveryInput = "test input"
        f.model.hideRecoveryInformation()
        XCTAssertTrue(f.model.secretKeyRecoveryInput.isEmpty)
    }

    func testSecretRevealNeedsApprovalAndExpires() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.copySecretKey()
        XCTAssertNil(f.board.string(forType: .string))
        try await f.approve(.revealSecret, password: "mistyped")
        XCTAssertFalse(f.model.showSecretKey)
        XCTAssertTrue(f.model.displayedSecretKey.isEmpty)
        f.model.cancelReauth()
        try await f.approve(.revealSecret)
        XCTAssertTrue(f.model.showSecretKey)
        XCTAssertFalse(f.model.displayedSecretKey.isEmpty)
        let timer = try XCTUnwrap(f.model.revealTimer)
        XCTAssertGreaterThan(timer.fireDate.timeIntervalSinceNow, 25)
        XCTAssertLessThanOrEqual(timer.fireDate.timeIntervalSinceNow, 30)
        timer.fire()
        XCTAssertTrue(f.model.displayedSecretKey.isEmpty)
        XCTAssertFalse(f.model.showSecretKey)
    }

    func testCancelOrLockInvalidatesApproval() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.requestApproval(.revealSecret)
        f.model.reauthPassword = f.master
        f.model.confirmReauth()
        f.model.cancelReauth()
        f.model.requestApproval(.disableAutoLock)
        f.model.reauthPassword = f.master
        f.model.confirmReauth()
        f.model.lock()
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
        XCTAssertTrue(f.settings.autoLockEnabled)
        XCTAssertFalse(f.model.showSecretKey)
        XCTAssertNil(f.model.pendingApproval)
    }

    func testFingerprintCancellationAndEnrollmentFailureKeepPasswordFallback() async throws {
        let f = try TestVault()
        try await f.create()
        f.quick.approve = false
        try await f.approve(.enroll)
        XCTAssertFalse(f.settings.biometricEnabled)
        XCTAssertNil(f.quick.key)
        f.quick.approve = true
        try await f.approve(.enroll)
        XCTAssertTrue(f.settings.biometricEnabled)
        f.model.lock()
        f.quick.approve = false
        f.model.attemptBiometricUnlock()
        XCTAssertFalse(f.model.isUnlocked)
        XCTAssertFalse(f.storage.hasKey)
        f.quick.approve = true
        f.model.attemptBiometricUnlock()
        XCTAssertTrue(f.model.isUnlocked)
        let replacement = "replacement \(UUID().uuidString)"
        try await f.change(to: replacement)
        XCTAssertFalse(f.settings.biometricEnabled)
        XCTAssertNil(f.quick.key)
        f.model.lock()
        try await f.unlock(replacement)
        XCTAssertTrue(f.model.isUnlocked)
    }

    func testTouchIDFailureReportsTheReasonAndSettingRollsBackOnSaveFailure() async throws {
        let f = try TestVault()
        try await f.create()
        f.quick.approve = false
        f.quick.lastIssue = .legacy(-34018)
        try await f.approve(.enroll)
        XCTAssertTrue(f.model.securityNotice.contains("-34018"))
        XCTAssertFalse(f.settings.biometricEnabled)
        f.quick.approve = true
        f.quick.lastIssue = nil
        f.fault.filename = "vault.enc"
        try await f.approve(.enroll)
        XCTAssertFalse(f.settings.biometricEnabled)
        XCTAssertFalse(f.model.isEnrollingTouchID)
        XCTAssertNil(f.quick.key)
        XCTAssertTrue(f.model.securityNotice.contains("disk space"))
        f.fault.filename = nil
        try await f.approve(.enroll)
        XCTAssertTrue(f.settings.biometricEnabled)
        XCTAssertTrue(f.model.securityNotice.isEmpty)
        f.model.lock()
        f.model.attemptBiometricUnlock()
        XCTAssertTrue(f.model.isUnlocked)
        f.model.disableBiometric()
        f.model.lock()
        try await f.unlock()
        XCTAssertTrue(f.model.isUnlocked)
        XCTAssertFalse(f.settings.biometricEnabled)
    }

    func testEarlierFingerprintCompletionCannotReopenLockedVault() async throws {
        let f = try TestVault()
        try await f.create()
        try await f.approve(.enroll)
        f.model.lock()
        f.quick.waitForUser = true
        f.model.attemptBiometricUnlock()
        let late = try XCTUnwrap(f.quick.pending)
        f.model.lock()
        late(f.quick.key)
        XCTAssertFalse(f.model.isUnlocked)
        XCTAssertFalse(f.storage.hasKey)
    }

    func testLegacyPreferenceRequiresEnrollmentAndProtectedSettingsNeedConfirmation() async throws {
        let f = try TestVault()
        try await f.create()
        f.settings.biometricEnabled = true
        f.settings.requireAuthToEdit = true
        f.model.lock()
        try await f.unlock()
        XCTAssertTrue(f.quick.retired)
        XCTAssertFalse(f.settings.biometricEnabled)
        XCTAssertFalse(f.model.securityNotice.isEmpty)
        f.model.requestApproval(.disableEditCheck)
        f.model.cancelReauth()
        XCTAssertTrue(f.settings.requireAuthToEdit)
        try await f.approve(.disableEditCheck)
        XCTAssertFalse(f.settings.requireAuthToEdit)
        try await f.approve(.disableAutoLock)
        XCTAssertFalse(f.settings.autoLockEnabled)
        try await f.approve(.disableClipboardClear)
        XCTAssertFalse(f.settings.clipboardClearEnabled)
    }

    func testLongerTimersNeedApprovalAndCancelKeepsOldValues() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.setIdleMinutes(1)
        f.model.setClipboardSeconds(10)
        XCTAssertEqual(f.settings.autoLockMinutes, 1)
        XCTAssertEqual(f.settings.clipboardClearSeconds, 10)
        f.model.setIdleMinutes(30)
        XCTAssertEqual(f.model.pendingApproval, .extendIdleLock(30))
        f.model.cancelReauth()
        f.model.setClipboardSeconds(90)
        XCTAssertEqual(f.model.pendingApproval, .extendClipboard(90))
        f.model.cancelReauth()
        XCTAssertEqual(f.settings.autoLockMinutes, 1)
        XCTAssertEqual(f.settings.clipboardClearSeconds, 10)
        try await f.approve(.extendIdleLock(3))
        try await f.approve(.extendClipboard(15))
        XCTAssertEqual(f.settings.autoLockMinutes, 3)
        XCTAssertEqual(f.settings.clipboardClearSeconds, 15)
        try await f.approve(.enableBrowserSearch)
        try await f.approve(.enableOpenAndCopy)
        XCTAssertTrue(f.settings.fillSearchFromBrowser && f.settings.openURLCopyPassword)
    }

    func testClearHistoryAuthenticatesAndOnlyPublishesAfterSave() async throws {
        let f = try TestVault()
        try await f.create()
        var login = TestVault.login()
        login.previousPasswords = [PasswordHistoryEntry(password: "disposable historical sample")]
        let other = TestVault.login()
        f.model.items = [login, other]
        XCTAssertTrue(f.model.persistVault())
        f.model.selectedItemID = login.id
        f.fault.filename = "vault.enc"
        try await f.approve(.clearHistory(login.id))
        XCTAssertEqual(f.model.items.first?.previousPasswords?.count, 1)
        f.fault.filename = nil
        f.model.selectedItemID = other.id
        try await f.approve(.clearHistory(login.id))
        XCTAssertEqual(f.model.items.first?.previousPasswords?.count, 1)
        f.model.selectedItemID = login.id
        try await f.approve(.clearHistory(login.id))
        f.model.lock()
        try await f.unlock()
        XCTAssertEqual(f.model.items.first?.password, login.password)
        XCTAssertNil(f.model.items.first?.previousPasswords)
    }

    func testEditGateRequiresFreshConfirmationForSelectedID() async throws {
        let f = try TestVault()
        try await f.create()
        let login = TestVault.login()
        f.model.items = [login]
        f.model.selectedItemID = login.id
        f.settings.requireAuthToEdit = true
        f.model.requestEditWithReauth(login)
        XCTAssertTrue(f.model.showReauthPrompt)
        XCTAssertFalse(f.model.isEditingItem)
        f.model.reauthPassword = f.master
        f.model.confirmReauth()
        try await eventually { !f.model.isReauthenticating }
        XCTAssertTrue(f.model.isEditingItem)
        XCTAssertFalse(f.model.showReauthPrompt)
    }
}
