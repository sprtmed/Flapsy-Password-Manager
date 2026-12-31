import XCTest

@MainActor
final class FeatureTests: XCTestCase {
    func testLoginEditsKeepTwentyChangesAndClearDrafts() async throws {
        let f = try TestVault()
        try await f.create()
        let model = f.model
        model.newType = .login
        model.newName = "Sample account"
        model.newUrl = "https://login.example.test"
        model.newUsername = "fixture"
        model.newPassword = "sample 0"
        model.saveNewItem()
        let id = try XCTUnwrap(model.items.first?.id)
        model.selectedItemID = id
        for number in 1...22 {
            model.requestEditWithReauth(try XCTUnwrap(model.selectedItem))
            model.editPassword = "sample \(number)"
            model.saveEditedItem()
            XCTAssertFalse(model.isEditingItem)
            XCTAssertTrue(model.editPassword.isEmpty)
        }
        let history = try XCTUnwrap(model.selectedItem?.previousPasswords)
        XCTAssertEqual(history.count, 20)
        XCTAssertEqual(history.first?.password, "sample 21")
        XCTAssertEqual(history.last?.password, "sample 2")
        model.requestEditWithReauth(try XCTUnwrap(model.selectedItem))
        model.editPassword = "draft"
        model.cancelEditing()
        XCTAssertTrue(model.editPassword.isEmpty)
        model.lock()
        try await f.unlock()
        XCTAssertEqual(model.items.first?.id, id)
        XCTAssertEqual(model.items.first?.previousPasswords?.count, 20)
        XCTAssertEqual(model.items.first?.password, "sample 22")
        model.deleteItem(id)
        XCTAssertTrue(model.activeItems.isEmpty)
        model.restoreItem(id)
        XCTAssertEqual(model.activeItems.first?.id, id)
    }

    func testNotesTasksTrashAndUndoSurviveSaveAndReopen() async throws {
        let f = try TestVault()
        try await f.create()
        let model = f.model
        let note = model.addNote()
        let rich = Data("disposable fixture formatting".utf8)
        model.updateNoteContent(note, rtfData: rich, plainText: "Sample note")
        model.toggleNoteFavorite(note)
        model.deleteNote(note)
        XCTAssertTrue(model.activeNotes.isEmpty)
        model.restoreNote(note)
        model.addTask("Sample task")
        let task = try XCTUnwrap(model.tasks.first?.id)
        model.toggleTask(task)
        model.clearCompletedTasks()
        XCTAssertTrue(model.tasks.isEmpty)
        model.undoTaskDeletion()
        XCTAssertTrue(model.tasks.first?.done == true)
        model.lock()
        try await f.unlock()
        XCTAssertEqual(model.activeNotes.first?.body, "Sample note")
        XCTAssertEqual(model.activeNotes.first?.rtfData, rich)
        XCTAssertTrue(model.activeNotes.first?.isFavorite == true)
        XCTAssertEqual(model.tasks.first?.id, task)
        model.deleteTask(task)
        model.lock()
        try await f.unlock()
        model.undoTaskDeletion()
        XCTAssertTrue(model.tasks.isEmpty)
    }

    func testGeneratedValuesAndCancellation() async throws {
        let generator = GeneratorViewModel()
        // The EFF list itself contains hyphenated words, such as "yo-yo".
        generator.separator = .spaces
        for kind in [GeneratorType.memorable, .pin, .random] {
            generator.generatorType = kind
            generator.generate()
            try await eventually { !generator.isGenerating }
            let value = generator.generatedPassword
            switch kind {
            case .memorable:
                let words = value.split(separator: " ").map(String.init)
                XCTAssertEqual(words.count, 6)
                XCTAssertTrue(words.allSatisfy(Set(EFFWordList.words).contains))
            case .pin:
                XCTAssertEqual(value.count, 6)
                XCTAssertTrue(value.allSatisfy(\.isNumber))
            case .random:
                XCTAssertEqual(value.count, 20)
            }
        }
        generator.generate()
        generator.clear()
        try await Task.sleep(nanoseconds: 400_000_000)
        XCTAssertFalse(generator.isGenerating || generator.copied)
        XCTAssertTrue(generator.generatedPassword.isEmpty)
    }

    func testTOTPMatchesPublishedRFC6238Fixture() throws {
        // RFC 6238, Appendix B. This is the public example, never a user secret.
        let base32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let uri = "otpauth://totp/Fixture?secret=\(base32)&issuer=Example"
        let secret = try XCTUnwrap(TOTPService.extractSecret(from: uri))
        let time = Date(timeIntervalSince1970: 59)
        let eight = try XCTUnwrap(TOTPService.generate(secret: secret, time: time, digits: 8))
        XCTAssertEqual(eight.code, "94287082")
        XCTAssertEqual(eight.remaining, 1)
        XCTAssertEqual(TOTPService.generate(secret: secret, time: time)?.code, "287082")
        XCTAssertNil(TOTPService.generate(secret: "not a base32 value!", time: time))
    }

    func testEncryptedBackupsOmitTrashAndPreserveRichNotesAndHistory() async throws {
        let f = try TestVault()
        try await f.create()
        var archived = TestVault.login(name: "Active")
        archived.previousPasswords = [PasswordHistoryEntry(password: "fixture previous value")]
        let trashed = TestVault.login(name: "Deleted")
        let rich = Note(body: "Keep", rtfData: Data("formatting".utf8))
        let deleted = Note(body: "Omit")
        f.model.items = [archived, trashed]
        f.model.notes = [rich, deleted]
        f.model.deleteItem(trashed.id)
        f.model.deleteNote(deleted.id)
        try await f.export()
        let result = try ImportService.shared.importFromFile(f.archive, password: f.backupPassword)
        XCTAssertEqual(result.items.map(\.id), [archived.id])
        XCTAssertEqual(result.items.first?.previousPasswords?.count, 1)
        XCTAssertEqual(result.appNotes.map(\.id), [rich.id])
        XCTAssertEqual(result.appNotes.first?.rtfData, rich.rtfData)
    }
}
