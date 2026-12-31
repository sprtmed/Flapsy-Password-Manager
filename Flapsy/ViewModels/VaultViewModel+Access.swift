import Combine
import CryptoKit
import Foundation

enum VaultApproval: Equatable {
    case edit(UUID), revealSecret, enroll, disableEditCheck, disableAutoLock, disableClipboardClear, erase
    case extendIdleLock(Int), extendClipboard(Int), clearHistory(UUID)
    case enableBrowserSearch, enableOpenAndCopy, retryKeyStorage

    var explanation: String {
        switch self {
        case .edit: return "Enter your master password to edit this login."
        case .retryKeyStorage: return "Enter your master password and original Secret Key to save the key on this Mac."
        case .revealSecret: return "Enter your master password to show your Secret Key for 30 seconds."
        case .enroll: return "Enter your master password to set up Touch ID."
        case .disableEditCheck: return "Enter your master password to turn off edit authentication."
        case .disableAutoLock: return "Enter your master password to turn off the idle timer."
        case .disableClipboardClear: return "Enter your master password to turn off clipboard clearing."
        case .extendIdleLock(let minutes):
            return "Enter your master password to increase the idle timer to \(minutes) minutes."
        case .extendClipboard(let seconds):
            return "Enter your master password to keep copies on the clipboard for \(seconds) seconds."
        case .clearHistory:
            return "Enter your master password to remove old passwords from this login. Existing backups may retain them."
        case .enableBrowserSearch: return "Enter your master password to let Flapsy read the active browser site."
        case .enableOpenAndCopy: return "Enter your master password to enable copying a password when opening its URL."
        case .erase: return "Enter your master password to erase this vault."
        }
    }
}

final class RetryState {
    private let defaults: UserDefaults
    private let attemptsKey = "com.knox.bruteforce.failedAttempts"
    private let deadlineKey = "com.knox.bruteforce.lockoutEnd"

    init(_ defaults: UserDefaults) { self.defaults = defaults }

    var attempts: Int { min(7, max(0, defaults.integer(forKey: attemptsKey))) }

    var remaining: Int {
        let seconds = defaults.double(forKey: deadlineKey) - Date().timeIntervalSince1970
        return seconds.isFinite ? Int(max(0, min(seconds.rounded(.up), 30))) : 0
    }

    func recordFailure() {
        let count = min(attempts + 1, 7)
        defaults.set(count, forKey: attemptsKey)
        if count >= 3 {
            let delay = min(30, 1 << (count - 2))
            defaults.set(Date().timeIntervalSince1970 + Double(delay), forKey: deadlineKey)
        }
    }

    func clear() {
        defaults.removeObject(forKey: attemptsKey)
        defaults.removeObject(forKey: deadlineKey)
    }
}

extension VaultViewModel {
    var canUseTouchID: Bool { quickUnlock.available }
    var hasQuickUnlock: Bool { canUseTouchID && quickUnlock.isEnabled }

    func renewLockoutTimer() {
        lockoutTimer?.invalidate()
        lockoutTimer = nil
        lockoutRemainingSeconds = retry.remaining
        isLockedOut = lockoutRemainingSeconds > 0
        guard isLockedOut else { return }
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] timer in
            guard let self else { timer.invalidate(); return }
            self.lockoutRemainingSeconds = self.retry.remaining
            self.isLockedOut = self.lockoutRemainingSeconds > 0
            if !self.isLockedOut { timer.invalidate() }
        }
        lockoutTimer = timer
        RunLoop.main.add(timer, forMode: .common)
    }

    private func authenticationError(_ error: Error) -> String {
        guard let error = error as? EncryptionError, error == .invalidPassword else {
            return error.localizedDescription
        }
        retry.recordFailure()
        renewLockoutTimer()
        return isLockedOut ? "Try again in \(lockoutRemainingSeconds) seconds." : error.localizedDescription
    }

    private func authenticated() {
        retry.clear()
        renewLockoutTimer()
    }

    func createMasterPassword() {
        guard !isLoading, !isUnlocked, currentScreen == .setup else { return }
        guard !storage.vaultFileExists else { setupError = "A vault already exists."; return }
        let password = setupPassword
        if let message = PasswordPolicy.problem(password, confirmation: setupConfirm) {
            setupError = message
            return
        }
        setupPassword = ""
        setupConfirm = ""
        setupError = ""
        isLoading = true
        let session = sessionID
        DispatchQueue.global(qos: .userInitiated).async { [weak self, storage] in
            let prepared = Result { try storage.prepareKey(password: password) }
            DispatchQueue.main.async {
                guard let self, self.sessionID == session else { return }
                self.isLoading = false
                do {
                    let pending = try prepared.get()
                    try storage.commit(pending, vault: .empty, creating: true)
                    self.quickUnlock.disable()
                    self.enterVault(.empty, onboarding: self.isOnboarding)
                    if let secret = pending.newSecret { self.presentSecret(secret, initial: true) }
                } catch {
                    self.setupError = "Could not create vault. \(error.localizedDescription)"
                }
            }
        }
    }

    func unlock() { unlockUsingPassword(recovering: false) }
    func unlockWithRecoveredSecretKey() { unlockUsingPassword(recovering: true) }

    private func unlockUsingPassword(recovering: Bool) {
        guard !isUnlocked, currentScreen == .lock, !isLoading, !showBiometricPrompt,
              !isLockedOut, retry.remaining == 0 else { return }
        let password = masterPasswordInput
        masterPasswordInput = ""
        guard !password.isEmpty else { triggerLockError("Enter your master password"); return }

        let recovered = recovering ? SecretKeyService.parseFromDisplay(secretKeyRecoveryInput) : nil
        secretKeyRecoveryInput = ""
        if recovering && recovered == nil {
            secretKeyRecoveryError = "Check your Emergency Kit format."
            return
        }
        isLoading = true
        lockError = false
        lockErrorMessage = ""
        secretKeyRecoveryError = ""
        let session = sessionID
        DispatchQueue.global(qos: .userInitiated).async { [weak self, storage] in
            let result = Result { () -> (OpenedVault, PendingVaultKey?) in
                let opened = try storage.open(masterPassword: password, recovered: recovered)
                let upgrade = opened.file.version == .v1 ? try storage.prepareKey(password: password) : nil
                return (opened, upgrade)
            }
            DispatchQueue.main.async {
                guard let self, self.sessionID == session else { return }
                self.isLoading = false
                do {
                    let (opened, upgrade) = try result.get()
                    try storage.activate(opened)
                    var vault = opened.vault
                    var warning = ""
                    if let upgrade {
                        do {
                            vault.settings.biometricEnabled = false
                            try storage.commit(upgrade, vault: vault)
                            self.quickUnlock.disable()
                        } catch {
                            storage.lockVault()
                            throw error
                        }
                    }
                    if let recovered, (!storage.secrets.storeSecretKey(recovered)
                        || storage.secrets.retrieveSecretKey() != recovered) {
                        self.needsKeyStorageRetry = true
                        warning = "Keep your Emergency Kit. The key couldn't be saved and may be needed again."
                        vault.settings.biometricEnabled = false
                        self.quickUnlock.disable()
                    }
                    if !self.quickUnlock.retireLegacyItem() {
                        warning += (warning.isEmpty ? "" : " ") + (self.quickUnlock.lastIssue?.message
                            ?? "Couldn’t retire the old shortcut. Check your login keychain and retry Touch ID.")
                    }
                    self.enterVault(vault)
                    if !warning.isEmpty { self.securityNotice = warning }
                    if let secret = upgrade?.newSecret { self.presentSecret(secret, initial: true) }
                } catch EncryptionError.secretKeyMissing {
                    self.needsSecretKeyRecovery = true
                    self.triggerLockError("Enter the Secret Key from your Emergency Kit.")
                } catch {
                    let message = self.authenticationError(error)
                    if recovering {
                        self.secretKeyRecoveryError = error as? EncryptionError == .invalidPassword && !self.isLockedOut
                            ? "Incorrect password or Secret Key, or damaged vault." : message
                    } else {
                        self.triggerLockError(message)
                    }
                }
            }
        }
    }

    private func enterVault(_ vault: VaultData, onboarding: Bool = false) {
        sessionID = UUID()
        authenticated()
        items = vault.items
        categories = vault.categories
        notes = vault.notes
        noteTags = vault.noteTags
        tasks = vault.tasks
        settingsViewModel?.loadFromVaultSettings(vault.settings)
        if vault.settings.biometricEnabled && !quickUnlock.isEnabled {
            settingsViewModel?.biometricEnabled = false
            securityNotice = "Set up Touch ID again in Settings to use fingerprint-bound quick unlock."
        }
        if needsKeyStorageRetry {
            // A previous or unreadable local record is not proof that the
            // Emergency Kit used to open this vault was saved successfully.
            secretStorageDescription = "Not saved"
        } else {
            storage.secrets.migrateToSecureEnclaveIfNeeded()
            secretStorageDescription = storage.secrets.storageDescription
        }
        currentPanel = .list
        showFavoritesOnly = settingsViewModel?.defaultFavoritesFilter ?? false
        sortOption = settingsViewModel?.defaultSortOption ?? .newestFirst
        isOnboarding = onboarding
        onboardingPasswordCreated = onboarding
        if !onboarding { currentScreen = .vault }
        isUnlocked = true
        lockError = false
        lockErrorMessage = ""
        needsSecretKeyRecovery = false
        biometricFailed = false
        markSaved(vault.settings)
        setupAutoSave()
    }

    func attemptBiometricUnlock() {
        guard !isUnlocked, currentScreen == .lock, !isLoading, !showBiometricPrompt,
              !isLockedOut, retry.remaining == 0, !needsSecretKeyRecovery, hasQuickUnlock else { return }
        let session = sessionID
        showBiometricPrompt = true
        biometricFailed = false
        quickUnlock.unlock { [weak self] key in
            guard let self, self.sessionID == session else { return }
            self.showBiometricPrompt = false
            guard let key else { self.biometricFailed = true; return }
            do {
                let opened = try self.storage.open(quickUnlockKey: key)
                guard opened.vault.settings.biometricEnabled else {
                    self.quickUnlock.disable()
                    self.biometricFailed = true
                    return
                }
                try self.storage.activate(opened)
                self.enterVault(opened.vault)
                if self.storage.secrets.retrieveSecretKey() == nil {
                    self.needsKeyStorageRetry = true
                    self.securityNotice = "Secret Key unavailable. Use your Emergency Kit in Settings before relying on password unlock."
                }
            } catch {
                self.biometricFailed = true
            }
        }
    }

    func enableBiometric() {
        guard !isEnrollingTouchID else { return }
        requestApproval(.enroll)
    }

    func disableBiometric() {
        guard isUnlocked else { return }
        isEnrollingTouchID = false
        if !quickUnlock.disable() {
            securityNotice = quickUnlock.lastIssue?.message ?? "Could not remove the Touch ID item from Keychain."
        }
        settingsViewModel?.biometricEnabled = false
        persistVault()
    }

    func dismissBiometricPrompt() { showEnableBiometricPrompt = false }

    // A single, cancelable authorization in the current unlocked session.
    // The derived candidate is never installed by a verification operation.
    func verifyCurrentPassword(_ password: String, recovered: Data? = nil,
                               onFailure: @escaping (String) -> Void,
                               onSuccess: @escaping (VaultCredentials) -> Void) {
        guard isUnlocked else { return }
        guard !password.isEmpty else { onFailure("Enter your current master password."); return }
        guard !isLockedOut, retry.remaining == 0 else { onFailure("Wait for the retry timer."); return }
        guard authorizationID == nil else { onFailure("Finish the current authentication first."); return }
        let request = UUID()
        authorizationID = request
        DispatchQueue.global(qos: .userInitiated).async { [weak self, storage] in
            let result = Result { try storage.credentials(password: password, recovered: recovered) }
            DispatchQueue.main.async {
                guard let self, self.isUnlocked, self.authorizationID == request else { return }
                self.authorizationID = nil
                do {
                    let credentials = try result.get()
                    guard storage.accepts(credentials) else { throw EncryptionError.invalidPassword }
                    self.authenticated()
                    onSuccess(credentials)
                } catch {
                    onFailure(self.authenticationError(error))
                }
            }
        }
    }

    func requestApproval(_ action: VaultApproval) {
        guard isUnlocked, !isChangingPassword, !isExporting, !isReauthenticating, !isEnrollingTouchID else { return }
        pendingApproval = action
        reauthError = ""
        reauthPassword = ""
        showReauthPrompt = true
    }

    func setIdleMinutes(_ value: Int) {
        guard isUnlocked, let settings = settingsViewModel, (1...30).contains(value) else { return }
        if Double(value) > settings.autoLockMinutes { requestApproval(.extendIdleLock(value)) }
        else { settings.autoLockMinutes = Double(value) }
    }

    func setClipboardSeconds(_ value: Int) {
        guard isUnlocked, let settings = settingsViewModel, (5...120).contains(value) else { return }
        if Double(value) > settings.clipboardClearSeconds { requestApproval(.extendClipboard(value)) }
        else { settings.clipboardClearSeconds = Double(value) }
    }

    func requestEditWithReauth(_ item: VaultItem) {
        guard isUnlocked else { return }
        guard settingsViewModel?.requireAuthToEdit == true, item.type == .login,
              !(item.password ?? "").isEmpty else { startEditing(item); return }
        let id = item.id
        guard settingsViewModel?.biometricEnabled == true, hasQuickUnlock else {
            requestApproval(.edit(id))
            return
        }
        let session = sessionID
        quickUnlock.unlock { [weak self] key in
            guard let self, self.isUnlocked, self.sessionID == session,
                  self.selectedItemID == id, let current = self.selectedItem else { return }
            if let key, self.storage.accepts(VaultCredentials(passwordKey: key, secret: nil)) {
                self.startEditing(current)
            } else {
                self.requestApproval(.edit(id))
            }
        }
    }

    func confirmReauth() {
        guard isUnlocked, showReauthPrompt, !isReauthenticating, let action = pendingApproval else { return }
        let password = reauthPassword
        reauthPassword = ""
        var recovered: Data?
        if action == .retryKeyStorage {
            guard needsKeyStorageRetry, let key = SecretKeyService.parseFromDisplay(secretKeyRecoveryInput) else {
                reauthError = "Check your Emergency Kit format."
                return
            }
            recovered = key
            secretKeyRecoveryInput = ""
        }
        isReauthenticating = true
        reauthError = ""
        verifyCurrentPassword(password, recovered: recovered) { [weak self] message in
            self?.reauthError = message
            self?.isReauthenticating = false
        } onSuccess: { [weak self] credentials in
            guard let self, self.pendingApproval == action else { return }
            self.cancelReauth()
            switch action {
            case .edit(let id):
                if let item = self.selectedItem, item.id == id { self.startEditing(item) }
            case .retryKeyStorage:
                guard let secret = credentials.secret, self.storage.secrets.storeSecretKey(secret),
                      self.storage.secrets.retrieveSecretKey() == secret else {
                    self.securityNotice = "Secret Key still unavailable on this Mac. Keep your Emergency Kit."
                    return
                }
                self.needsKeyStorageRetry = false
                self.secretStorageDescription = self.storage.secrets.storageDescription
                self.securityNotice = "Secret Key saved and verified. Keep your Emergency Kit for recovery."
            case .revealSecret:
                guard let secret = credentials.secret else {
                    self.securityNotice = "Secret Key unavailable. Check your Emergency Kit."
                    return
                }
                self.presentSecret(secret, initial: false)
            case .enroll:
                let session = self.sessionID
                self.isEnrollingTouchID = true
                self.quickUnlock.enroll(credentials.passwordKey) { [weak self] saved in
                    guard let self, self.isUnlocked, self.sessionID == session, self.isEnrollingTouchID else { return }
                    self.isEnrollingTouchID = false
                    guard saved else {
                        self.securityNotice = self.quickUnlock.lastIssue?.message
                            ?? "Touch ID setup did not finish. Use your master password."
                        return
                    }
                    self.settingsViewModel?.biometricEnabled = true
                    guard self.persistVault() else {
                        self.settingsViewModel?.biometricEnabled = false
                        let removed = self.quickUnlock.disable()
                        self.securityNotice = removed
                            ? "Couldn’t save the Touch ID setting. Check disk space and try again."
                            : "Couldn’t save the Touch ID setting or remove the shortcut. Check your login keychain."
                        return
                    }
                    self.securityNotice = ""
                }
            case .disableEditCheck: self.settingsViewModel?.requireAuthToEdit = false
            case .disableAutoLock: self.settingsViewModel?.autoLockEnabled = false
            case .disableClipboardClear: self.settingsViewModel?.clipboardClearEnabled = false
            case .extendIdleLock(let value):
                if (1...30).contains(value) { self.settingsViewModel?.autoLockMinutes = Double(value) }
            case .extendClipboard(let value):
                if (5...120).contains(value) { self.settingsViewModel?.clipboardClearSeconds = Double(value) }
            case .enableBrowserSearch: self.settingsViewModel?.fillSearchFromBrowser = true
            case .enableOpenAndCopy: self.settingsViewModel?.openURLCopyPassword = true
            case .clearHistory(let id):
                guard self.selectedItemID == id, let index = self.items.firstIndex(where: { $0.id == id }) else { return }
                var replacement = self.snapshot()
                replacement.items[index].previousPasswords = nil
                do {
                    try self.storage.saveVault(replacement)
                    self.items = replacement.items
                    self.markSaved(replacement.settings)
                    self.showToast("Password history cleared")
                } catch {
                    self.securityNotice = "Could not clear password history. Check your disk and vault location."
                }
            case .erase: self.finishReset(keepArchive: false)
            }
        }
    }

    func cancelReauth() {
        if isReauthenticating { authorizationID = nil }
        if pendingApproval == .retryKeyStorage { secretKeyRecoveryInput = "" }
        pendingApproval = nil
        showReauthPrompt = false
        isReauthenticating = false
        reauthPassword = ""
        reauthError = ""
    }

    private func presentSecret(_ secret: Data, initial: Bool) {
        guard isUnlocked else { return }
        dismissSecretKeyDisplay()
        displayedSecretKey = SecretKeyService.formatForDisplay(secret)
        showSecretKey = true
        isInitialSecretDisplay = initial
        let timer = Timer(timeInterval: initial ? 120 : 30, repeats: false) { [weak self] _ in
            self?.expireSecretKeyDisplay()
        }
        revealTimer = timer
        RunLoop.main.add(timer, forMode: .common)
    }

    func hideRecoveryInformation() {
        if pendingApproval == .revealSecret || pendingApproval == .retryKeyStorage {
            cancelReauth()
        }
        secretKeyRecoveryInput = ""
        expireSecretKeyDisplay()
    }

    private func expireSecretKeyDisplay() {
        guard showSecretKey else { return }
        if isInitialSecretDisplay && isUnlocked && securityNotice.isEmpty {
            securityNotice = "Secret Key hidden. Show it again in Settings with your master password."
        }
        dismissSecretKeyDisplay()
    }

    func copySecretKey() {
        guard isUnlocked, showSecretKey, !displayedSecretKey.isEmpty else { return }
        copyToClipboard(displayedSecretKey, fieldName: "secretKey")
    }

    func dismissSecretKeyDisplay() {
        revealTimer?.invalidate()
        revealTimer = nil
        showSecretKey = false
        displayedSecretKey = ""
        isInitialSecretDisplay = false
    }

    var changeNewPasswordStrength: Int { PasswordStrength.calculate(changeNewPassword) }

    func changePassword() {
        guard isUnlocked, !isChangingPassword, !isExporting, !showReauthPrompt, !isEnrollingTouchID else { return }
        let old = changeOldPassword
        let new = changeNewPassword
        let confirm = changeConfirmPassword
        resetChangePassword()
        if let message = PasswordPolicy.problem(new, confirmation: confirm) {
            changePasswordError = message
            return
        }
        guard old != new else { changePasswordError = "Choose a different password."; return }
        isChangingPassword = true
        verifyCurrentPassword(old) { [weak self] message in
            self?.changePasswordError = message
            self?.isChangingPassword = false
        } onSuccess: { [weak self] credentials in
            guard let self else { return }
            let session = self.sessionID
            let secret = credentials.secret
            DispatchQueue.global(qos: .userInitiated).async { [weak self, storage = self.storage] in
                let result = Result { try storage.prepareKey(password: new, keeping: secret) }
                DispatchQueue.main.async {
                    guard let self, self.isUnlocked, self.sessionID == session else { return }
                    self.isChangingPassword = false
                    do {
                        let pending = try result.get()
                        var replacement = self.snapshot()
                        replacement.settings.biometricEnabled = false
                        try storage.commit(pending, vault: replacement)
                        self.markSaved(replacement.settings)
                        self.quickUnlock.cancel()
                        self.dismissSecretKeyDisplay()
                        if !self.quickUnlock.disable() {
                            self.securityNotice = "Password changed. The previous Touch ID key could not be removed."
                        }
                        self.settingsViewModel?.biometricEnabled = false
                        self.changePasswordSuccess = true
                        if let created = pending.newSecret { self.presentSecret(created, initial: true) }
                    } catch {
                        self.changePasswordError = "Password unchanged. \(error.localizedDescription)"
                    }
                }
            }
        }
    }

    func resetChangePassword() {
        changeOldPassword = ""
        changeNewPassword = ""
        changeConfirmPassword = ""
        changePasswordError = ""
        changePasswordSuccess = false
        isChangingPassword = false
    }

    func resetVault() {
        guard isUnlocked, showResetConfirmation, resetConfirmText == "DELETE" else { return }
        requestApproval(.erase)
    }

    func startFresh() {
        guard !isUnlocked, currentScreen == .lock, !isLoading, !showBiometricPrompt,
              showStartFreshConfirmation, startFreshConfirmText == "DESTROY" else { return }
        finishReset(keepArchive: true)
    }

    private func finishReset(keepArchive: Bool) {
        let cleaned: Bool
        do {
            cleaned = try storage.deleteVaultFiles(keepArchive: keepArchive)
        } catch {
            if keepArchive {
                cancelStartFresh()
                triggerLockError("Could not preserve a recovery copy. Your vault was left in place.")
            } else {
                cancelReset()
                securityNotice = "Could not remove the vault."
            }
            return
        }
        let removedQuickUnlock = quickUnlock.disable()
        endSession()
        authenticated()
        settingsViewModel?.resetToDefaults()
        isOnboarding = true
        currentScreen = .setup
        if !cleaned || !removedQuickUnlock {
            securityNotice = "Vault removed. Some local backup files or Keychain entries could not be removed."
        }
    }

    func cancelReset() {
        showResetConfirmation = false
        resetConfirmText = ""
        isResetting = false
    }

    func cancelStartFresh() {
        showStartFreshConfirmation = false
        startFreshConfirmText = ""
    }
}
