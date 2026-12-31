import XCTest

@MainActor
final class TransferTests: XCTestCase {
    func testMissingOrRejectedAuthorizationNeverShowsChooser() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.items = [TestVault.login()]
        var panels = 0
        f.model.chooseExportFile = { _ in panels += 1; return nil }
        f.beginExport(master: "", backup: f.backupPassword)
        XCTAssertFalse(f.model.exportError.isEmpty)
        f.beginExport(master: f.master, backup: "eight888")
        XCTAssertFalse(f.model.exportError.isEmpty)
        f.beginExport(master: f.master, backup: f.master)
        XCTAssertFalse(f.model.exportError.isEmpty)
        f.beginExport(master: "incorrect", backup: f.backupPassword)
        try await eventually { !f.model.isExporting }
        XCTAssertFalse(f.model.exportError.isEmpty)
        f.model.startExportBackup()
        f.model.exportCSV()
        XCTAssertFalse(f.model.exportError.isEmpty)
        f.model.csvExportConfirmed = true
        f.model.exportCSV()
        XCTAssertFalse(f.model.exportError.isEmpty)
        XCTAssertEqual(panels, 0)
    }

    func testCancelAndLockAtSavePanelPreventBothExports() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.items = [TestVault.login()]
        f.beginExport(master: f.master, backup: f.backupPassword)
        f.model.cancelExport()
        XCTAssertTrue(f.model.exportMasterPassword.isEmpty)
        XCTAssertFalse(f.model.showExportSheet)
        f.model.chooseExportFile = { [weak f] format in
            f?.model.lock()
            return format == .csv ? f?.csv : f?.archive
        }
        f.beginExport(master: f.master, backup: f.backupPassword)
        try await eventually { !f.model.isExporting }
        XCTAssertFalse(f.model.isUnlocked)
        try await f.unlock()
        f.model.startExportBackup()
        f.model.csvExportConfirmed = true
        f.model.exportMasterPassword = f.master
        f.model.exportCSV()
        try await eventually { !f.model.isExporting }
        XCTAssertFalse(f.model.isUnlocked)
        XCTAssertFalse(FileManager.default.fileExists(atPath: f.archive.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: f.csv.path))
    }

    func testAuthorizedCSVIsOwnerOnlyAndDoesNotCountAsBackup() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.items = [TestVault.login()]
        f.model.startExportBackup()
        f.model.csvExportConfirmed = true
        f.model.exportMasterPassword = f.master
        f.model.exportCSV()
        try await eventually { !f.model.isExporting }
        XCTAssertEqual(try mode(f.csv), 0o600)
        XCTAssertTrue(try String(contentsOf: f.csv, encoding: .utf8).hasPrefix("type,name,url,username,password"))
        XCTAssertNil(f.settings.lastBackupDate)
        XCTAssertTrue(f.model.exportMasterPassword.isEmpty)
    }

    func testEncryptedBackupRestoresAllRecordTypesAndIsIdempotent() async throws {
        let original = try TestVault()
        try await original.create()
        let login = TestVault.login()
        let card = VaultItem.newCard(name: "Travel", cardType: "Other", cardHolder: "Sample",
                                     cardNumber: "fictional", expiry: "", cvv: "", cardNotes: "", category: "sample")
        let task = TodoTask(text: "Recurring", pri: true, repeatRule: .monthly, monthlyAnchorDay: 30)
        let note = Note(body: "Fixture", tag: "tag")
        original.model.tasks = [task]
        original.model.items = [login, card]
        original.model.notes = [note]
        original.model.categories = [VaultCategory(key: "sample", label: "My demo", color: "000099")]
        original.model.noteTags = [VaultCategory(key: "tag", label: "My label", color: "FF6600")]
        original.settings.clipboardClearSeconds = 10
        try await original.export()
        XCTAssertEqual(try mode(original.archive), 0o600)
        XCTAssertNotNil(original.settings.lastBackupDate)
        original.model.lock()
        original.secrets.value = nil
        let restored = try TestVault()
        try await restored.create()
        for _ in 0..<2 {
            try await restored.merge(from: original.archive, password: original.backupPassword)
        }
        restored.model.lock()
        try await restored.unlock()
        XCTAssertEqual(restored.model.items.map(\.id), [login.id, card.id])
        XCTAssertTrue(restored.model.items.first?.password == login.password)
        XCTAssertEqual(restored.model.categories.first?.label, "My demo")
        XCTAssertEqual(restored.model.notes.map(\.id), [note.id])
        XCTAssertEqual(restored.model.notes.first?.tag, restored.model.noteTags.first?.key)
        XCTAssertEqual(restored.model.noteTags.count, 1)
        XCTAssertEqual(restored.model.tasks.map(\.id), [task.id])
        XCTAssertEqual(restored.model.tasks.first?.monthlyAnchorDay, 30)
        XCTAssertEqual(restored.model.tasks.first?.repeatRule, .monthly)
        XCTAssertEqual(restored.settings.clipboardClearSeconds, 30)
        XCTAssertFalse(restored.settings.biometricEnabled)
    }

    func testTasksOnlyAndNotesOnlyRoundTrip() async throws {
        let a = try TestVault(), b = try TestVault()
        try await a.create()
        try await b.create()
        a.model.tasks = [TodoTask(text: "task only", done: true)]
        try await a.export()
        try await b.merge(from: a.archive, password: a.backupPassword)
        XCTAssertEqual(b.model.tasks.count, 1)
        XCTAssertEqual(b.model.tasks.first?.done, true)
        a.model.tasks = []
        a.model.notes = [Note(body: "note only")]
        try await a.export()
        try await b.merge(from: a.archive, password: a.backupPassword)
        XCTAssertEqual(b.model.notes.first?.body, "note only")
        XCTAssertEqual(b.model.tasks.count, 1)
    }

    func testMergeRemapsConflictingCategoriesWithoutOverwritingLocalRecords() throws {
        let local = VaultData(items: [], categories: [VaultCategory(key: "sample", label: "Local", color: "111111")],
                              settings: .defaults, noteTags: [VaultCategory(key: "tag", label: "Local", color: "333333")])
        let preview = ImportService.ImportResult(items: [TestVault.login()], format: .knoxBackup,
            appNotes: [Note(body: "Incoming", tag: "tag")],
            appNoteTags: [VaultCategory(key: "tag", label: "Remote", color: "222222")],
            categories: [VaultCategory(key: "sample", label: "Remote", color: "444444")])
        let merged = preview.merging(into: local, assigning: "")
        XCTAssertEqual(merged.categories.count, 2)
        XCTAssertEqual(merged.noteTags.count, 2)
        XCTAssertEqual(merged.categories.last?.key, merged.items.first?.category)
        XCTAssertEqual(merged.noteTags.last?.key, merged.notes.first?.tag)
        XCTAssertEqual(merged.categories.first?.label, "Local")
        XCTAssertEqual(preview.merging(into: merged, assigning: "").categories.count, 2)
    }

    func testLockedImportCannotRepopulateAndFailedSaveKeepsPreview() async throws {
        let f = try TestVault()
        try await f.create()
        f.model.tasks = [TodoTask(text: "import")]
        try await f.export()
        f.model.startImport()
        f.model.decryptKnoxBackup(password: f.backupPassword)
        f.model.lock()
        try await f.unlock()
        XCTAssertNil(f.model.importPreview)
        f.model.startImport()
        f.model.importPreview = ImportService.ImportResult(items: [TestVault.login()], format: .knoxBackup)
        f.fault.filename = "vault.enc"
        f.model.confirmImport()
        XCTAssertNotNil(f.model.importPreview)
        XCTAssertTrue(f.model.items.isEmpty)
        XCTAssertFalse(f.model.importError.isEmpty)
    }
}
