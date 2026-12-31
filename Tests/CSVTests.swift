import XCTest

@MainActor
final class CSVTests: XCTestCase {
    func testNativeCSVRoundTripPreservesCredentialsCardsAndPlainNotes() throws {
        let f = try TestVault()
        let password = "  ⛵️, \r\n\"A quoted test\"  "
        var login = TestVault.login(name: "'Original apostrophe", password: password, notes: "Before\r\nAfter")
        login.username = "   @example.test"
        login.totpSecret = "synthetic totp field"
        login.isFavorite = true
        let card = VaultItem.newCard(name: "Travel", cardType: "Other", cardHolder: "Example Account",
                                     cardNumber: "0000-synthetic", expiry: "01/30", cvv: "007",
                                     cardNotes: "Notes, plus \"quotes\"", category: "sample")
        let note = Note(body: "  sample\r\npreserved\n  ", isFavorite: true)
        let raw = try ExportService.shared.csvData(items: [login, card], notes: [note])
        try PrivateFile.write(raw, to: f.csv)
        let result = try ImportService.shared.importFromFile(f.csv)
        XCTAssertEqual(result.format, .flapsyCSV)
        XCTAssertEqual(result.loginCount, 1)
        XCTAssertEqual(result.cardCount, 1)
        let first = try XCTUnwrap(result.items.first)
        XCTAssertTrue(first.password?.utf8.elementsEqual(password.utf8) == true)
        XCTAssertEqual(first.name, login.name)
        XCTAssertEqual(first.loginNotes, login.loginNotes)
        XCTAssertEqual(first.username, login.username)
        XCTAssertEqual(first.totpSecret, login.totpSecret)
        XCTAssertTrue(first.isFavorite)
        XCTAssertEqual(result.items.last?.cardHolder, card.cardHolder)
        XCTAssertEqual(result.items.last?.cardNumber, card.cardNumber)
        XCTAssertEqual(result.items.last?.cardType, card.cardType)
        XCTAssertEqual(result.items.last?.cvv, card.cvv)
        XCTAssertEqual(result.items.last?.expiry, card.expiry)
        XCTAssertEqual(result.items.last?.cardNotes, card.cardNotes)
        XCTAssertEqual(result.appNotes.first?.body, note.body)
        XCTAssertEqual(result.appNotes.first?.isFavorite, true)
    }

    func testNativeCSVEscapesSpecialPrefixesReversibly() throws {
        let f = try TestVault()
        let examples = ["=sample", "+field", "-leading", "@account", "＝label", "\tStored",
                        "  +text", "\rnew", "'already", "''quoted", "'=literal"]
        let items = examples.map { TestVault.login(password: $0) }
        let raw = try ExportService.shared.csvData(items: items)
        let rows = try ImportService.shared.parseCSV(String(decoding: raw, as: UTF8.self))
        XCTAssertEqual(rows.count, examples.count + 1)
        for row in rows.dropFirst() {
            XCTAssertTrue(row[4].hasPrefix("'"))
        }
        try PrivateFile.write(raw, to: f.csv)
        let restored = try ImportService.shared.importFromFile(f.csv)
        XCTAssertEqual(restored.items.compactMap(\.password), examples)
    }

    func testWindowsCSVAndExternalFormatsKeepExactPasswordBytes() throws {
        let f = try TestVault()
        for (columns, row, format) in [
            ("name,url,username,password", "Test,https://example.test,user,", ImportService.ImportFormat.chromeCSV),
            ("Title,Url,Username,Password", "Test,https://example.test,user,", .onePasswordCSV),
            ("name,login_uri,login_username,login_password", "Test,https://example.test,user,", .bitwardenCSV),
            ("label,uri,email,secret", "Test,https://example.test,user,", .genericCSV)
        ] {
            let input = "\u{FEFF}" + columns + "\r\n" + row + "\"  'sample  \"\r\n" + row + "  second  \r\n"
            try PrivateFile.write(Data(input.utf8), to: f.csv)
            let result = try ImportService.shared.importFromFile(f.csv)
            XCTAssertEqual(result.format, format)
            XCTAssertEqual(result.items.compactMap(\.password), ["  'sample  ", "  second  "])
        }
    }

    func testLegacyNativeCSVAndTruncatedRows() throws {
        let f = try TestVault()
        let header = FlapsyCSV.legacyColumns.joined(separator: ",") + "\n"
        let row = "login,Trial,https://example.test,user,  sample  ,fixture,,,,,Memo,work,1,,\n"
        try PrivateFile.write(Data((header + row).utf8), to: f.csv)
        let result = try ImportService.shared.importFromFile(f.csv)
        XCTAssertEqual(result.items.first?.totpSecret, "fixture")
        XCTAssertEqual(result.items.first?.password, "  sample  ")
        XCTAssertEqual(result.items.first?.loginNotes, "Memo")
        try PrivateFile.write(Data((header + "card,short\n").utf8), to: f.csv)
        XCTAssertThrowsError(try ImportService.shared.importFromFile(f.csv))
        XCTAssertThrowsError(try ImportService.shared.parseCSV("header\n\"unfinished"))
    }
}
