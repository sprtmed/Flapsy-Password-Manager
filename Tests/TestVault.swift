import XCTest
import AppKit
import CryptoKit

/// No test writes to Application Support, a production preference domain,
/// the general pasteboard, Keychain, an actual browser or an HTTP endpoint.
final class TestSecretStore: SecretKeyStoring {
    var value: Data?
    var refuseStorage = false
    var refuseRemoval = false
    var storageDescription: String { value == nil ? "Unavailable" : "Test store" }
    func retrieveSecretKey() -> Data? { value }
    func storeSecretKey(_ keyData: Data) -> Bool {
        guard !refuseStorage else { return false }
        value = keyData
        return true
    }
    func deleteSecretKey() -> Bool {
        guard !refuseRemoval else { return false }
        value = nil
        return true
    }
    func migrateToSecureEnclaveIfNeeded() {}
}

final class TestQuickUnlock: QuickUnlocking {
    var available = true
    var lastIssue: QuickUnlockIssue?
    var key: SymmetricKey?
    var isEnabled: Bool { key != nil }
    var approve = true
    var retired = false
    var waitForUser = false
    var pending: ((SymmetricKey?) -> Void)?
    func enroll(_ key: SymmetricKey, completion: @escaping (Bool) -> Void) {
        if approve { self.key = key }
        completion(approve)
    }
    func unlock(completion: @escaping (SymmetricKey?) -> Void) {
        if waitForUser { pending = completion }
        else { completion(approve ? key : nil) }
    }
    func cancel() { pending = nil }
    func disable() -> Bool { key = nil; return true }
    func retireLegacyItem() -> Bool { retired = true; return true }
}

final class WriteFault {
    var filename: String?
    var failAfterVerification = false
    func write(_ data: Data, to url: URL, replace: Bool, verify: ((Data) throws -> Void)?) throws {
        if url.lastPathComponent == filename {
            try PrivateFile.write(data, to: url, replace: replace) { staged in
                if self.failAfterVerification { try verify?(staged) }
                throw CocoaError(.fileWriteOutOfSpace)
            }
        } else {
            try PrivateFile.write(data, to: url, replace: replace, verify: verify)
        }
    }
}

final class TestVault {
    // A caller can point disposable fixtures at another test volume to
    // exercise filesystems with different macOS Data Protection support.
    let directory = (ProcessInfo.processInfo.environment["FLAPSY_TEST_ROOT"].map {
        URL(fileURLWithPath: $0, isDirectory: true)
    } ?? FileManager.default.temporaryDirectory).appendingPathComponent("FlapsyTest-\(UUID().uuidString)")
    let suite = "FlapsyTests.\(UUID().uuidString)"
    let defaults: UserDefaults
    let secrets = TestSecretStore()
    let quick = TestQuickUnlock()
    let fault = WriteFault()
    let storage: StorageService
    let settings = SettingsViewModel(saveUpdatePreference: { _ in })
    let board = NSPasteboard(name: NSPasteboard.Name("FlapsyTests.\(UUID().uuidString)"))
    let clipboard: ClipboardService
    let model: VaultViewModel
    let master = "  fixture master \(UUID().uuidString)  "
    let backupPassword = "independent export \(UUID().uuidString)"
    var archive: URL { directory.appendingPathComponent("fixture.knox") }
    var csv: URL { directory.appendingPathComponent("fixture.csv") }

    init() throws {
        try PrivateFile.prepareDirectory(directory)
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        storage = StorageService(directory: directory.appendingPathComponent("Vault"), secrets: secrets, write: fault.write)
        clipboard = ClipboardService(pasteboard: board)
        model = VaultViewModel(storage: storage, quickUnlock: quick, clipboard: clipboard, preferences: defaults)
        model.settingsViewModel = settings
        model.breachTransport = { _ in throw URLError(.notConnectedToInternet) }
        model.chooseExportFile = { [weak self] in $0 == .csv ? self?.csv : self?.archive }
        model.chooseImportFile = { [weak self] in self?.archive }
    }

    deinit {
        model.endSession()
        board.releaseGlobally()
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: directory)
    }

    @MainActor
    func create(keepOverlay: Bool = false) async throws {
        model.setupPassword = master
        model.setupConfirm = master
        model.createMasterPassword()
        try await eventually { !self.model.isLoading }
        XCTAssertTrue(model.isUnlocked, model.setupError)
        if !keepOverlay {
            model.dismissSecretKeyDisplay()
            model.isOnboarding = false
            model.currentScreen = .vault
        }
    }

    @MainActor
    func unlock(_ password: String? = nil) async throws {
        model.masterPasswordInput = password ?? master
        model.unlock()
        try await eventually { !self.model.isLoading }
    }

    @MainActor
    func approve(_ action: VaultApproval, password: String? = nil) async throws {
        model.requestApproval(action)
        model.reauthPassword = password ?? master
        model.confirmReauth()
        try await eventually { !self.model.isReauthenticating }
    }

    @MainActor
    func change(to replacement: String) async throws {
        model.changeOldPassword = master
        model.changeNewPassword = replacement
        model.changeConfirmPassword = replacement
        model.changePassword()
        try await eventually { !self.model.isChangingPassword }
    }

    func beginExport(master: String, backup: String) {
        model.startExportBackup()
        model.exportPasswordInput = backup
        model.exportPasswordConfirm = backup
        model.exportMasterPassword = master
        model.exportEncryptedBackup()
    }

    @MainActor
    func export() async throws {
        beginExport(master: master, backup: backupPassword)
        try await eventually { !self.model.isExporting }
        XCTAssertTrue(FileManager.default.fileExists(atPath: archive.path), model.exportError)
    }

    @MainActor
    func merge(from url: URL, password: String) async throws {
        model.chooseImportFile = { url }
        model.startImport()
        model.decryptKnoxBackup(password: password)
        try await eventually { !self.model.isImporting }
        XCTAssertTrue(model.importError.isEmpty, model.importError)
        model.confirmImport()
        XCTAssertTrue(model.importError.isEmpty, model.importError)
    }

    static func login(url: String = "https://login.example.test/account",
                      name: String = "Demo", password: String = "Synthetic fixture entry 97!",
                      notes: String? = nil) -> VaultItem {
        .newLogin(name: name, url: url, username: "test", password: password,
                  category: "sample", loginNotes: notes)
    }
}

@MainActor
func eventually(timeout: TimeInterval = 45, file: StaticString = #filePath, line: UInt = #line,
                _ condition: () -> Bool) async throws {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        if Date() > deadline {
            XCTFail("Timed out waiting for fixture state", file: file, line: line)
            throw CocoaError(.userCancelled)
        }
        try await Task.sleep(nanoseconds: 10_000_000)
    }
}
