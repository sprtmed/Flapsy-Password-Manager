import XCTest
import CryptoKit

/// The fixed test vectors come from the v2.6.10 sources at fb4e007, run
/// against a private temporary directory with an in-memory Secret Key store.
/// The inputs here are synthetic, deliberately short legacy credentials.
/// Keeping the old bytes independent of the new writer catches format drift.
@MainActor
final class CompatibilityTests: XCTestCase {
    private let password = "Test-v2.6.10"
    private let archivePassword = "Fixture8"
    private let secret = Data((0..<16).map { UInt8($0 * 7 + 1) })

    private func fixture(_ name: String) throws -> Data {
        let bundle = Bundle(for: CompatibilityTests.self)
        let url = try XCTUnwrap(bundle.url(forResource: "Legacy2610", withExtension: "json"))
        let data = try JSONDecoder().decode([String: Data].self, from: Data(contentsOf: url))
        return try XCTUnwrap(data[name])
    }

    private func install(_ name: String, in f: TestVault) throws {
        try PrivateFile.prepareDirectory(f.storage.appSupportDirectory)
        try PrivateFile.write(fixture(name), to: f.storage.vaultFileURL)
        try PrivateFile.write(fixture("Knox/salt.dat"), to: f.storage.saltFileURL)
        f.model.currentScreen = .lock
        f.model.isOnboarding = false
    }

    func testBothV1FormatsMigrateAndWorkAfterRestart() async throws {
        for name in ["headerless.enc", "v1.enc"] {
            let f = try TestVault()
            try install(name, in: f)
            try await f.unlock(password)
            XCTAssertTrue(f.model.isUnlocked, f.model.lockErrorMessage)
            XCTAssertTrue(f.model.showSecretKey)
            XCTAssertEqual(f.model.items.first?.name, "Legacy login")
            XCTAssertEqual(f.model.tasks.first?.text, "Legacy task")
            XCTAssertEqual(f.model.notes.first?.body, "Legacy note")
            XCTAssertEqual(f.model.categories.first?.label, "Legacy")
            XCTAssertEqual(try Data(contentsOf: f.storage.vaultBackupURL), try fixture(name))
            f.model.lock()
            let prior = try VaultFile(Data(contentsOf: f.storage.vaultBackupURL)) {
                try Data(contentsOf: f.storage.backupSaltURL)
            }
            XCTAssertEqual(prior.version, .v1)
            let previousKey = try XCTUnwrap(EncryptionService.deriveKeyV1Standalone(from: password, salt: prior.salt))
            XCTAssertEqual(try prior.open(using: previousKey).items.first?.name, "Legacy login")
            let restarted = StorageService(directory: f.storage.appSupportDirectory, secrets: f.secrets)
            let saved = try restarted.open(masterPassword: password)
            XCTAssertEqual(saved.file.version, .v2)
            XCTAssertEqual(saved.vault.items.first?.name, "Legacy login")
        }
    }

    func testInterruptedV1MigrationPreservesOriginalAndAllowsRetry() async throws {
        for name in ["headerless.enc", "v1.enc"] {
            let f = try TestVault()
            try install(name, in: f)
            f.fault.filename = "vault.enc"
            try await f.unlock(password)
            XCTAssertFalse(f.model.isUnlocked)
            XCTAssertFalse(f.storage.hasKey)
            XCTAssertFalse(f.model.showSecretKey)
            XCTAssertEqual(f.model.retry.attempts, 0)
            XCTAssertEqual(try Data(contentsOf: f.storage.vaultFileURL), try fixture(name))
            let restarted = StorageService(directory: f.storage.appSupportDirectory, secrets: f.secrets)
            XCTAssertEqual(try restarted.open(masterPassword: password).file.version, .v1)
            f.fault.filename = nil
            try await f.unlock(password)
            XCTAssertTrue(f.model.isUnlocked)
            XCTAssertTrue(f.model.showSecretKey)
        }
    }

    func testV2AndPortableBackupKeepLegacyPasswordsAndAllRecords() async throws {
        let f = try TestVault()
        try install("Knox/vault.enc", in: f)
        f.secrets.value = secret
        try await f.unlock(password)
        XCTAssertTrue(f.model.isUnlocked, f.model.lockErrorMessage)
        XCTAssertFalse(f.model.showSecretKey)
        XCTAssertEqual(f.secrets.value, secret)
        XCTAssertEqual(f.model.items.first?.name, "Legacy login")
        try PrivateFile.write(fixture("fixture.knox"), to: f.archive)
        let imported = try ImportService.shared.importFromFile(f.archive, password: archivePassword)
        XCTAssertEqual(imported.items.first?.id, f.model.items.first?.id)
        XCTAssertEqual(imported.appNotes.first?.body, "Legacy note")
        XCTAssertEqual(imported.tasks.first?.text, "Legacy task")
        XCTAssertEqual(imported.categories.first?.label, "Legacy")
    }

    func testOlderPortableFormatsCanBeImported() throws {
        let f = try TestVault()
        var payload = VaultData.empty
        payload.tasks = [TodoTask(text: "Early backup")]
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let salt = EncryptionService.shared.generateSalt()
        for version in [UInt32(1), UInt32(2)] {
            var bytes = Data("FLPY".utf8)
            withUnsafeBytes(of: version.bigEndian) { bytes.append(contentsOf: $0) }
            bytes.append(salt)
            let key: SymmetricKey
            if version == 2 {
                bytes.append(secret)
                key = try XCTUnwrap(EncryptionService.deriveKeyV2Standalone(
                    from: archivePassword, salt: salt, secretKey: secret))
            } else {
                let derived = try XCTUnwrap(Argon2Service.shared.deriveKey(from: archivePassword, salt: salt))
                key = SymmetricKey(data: derived)
            }
            bytes.append(try EncryptionService.shared.encrypt(encoder.encode(payload), using: key))
            try PrivateFile.write(bytes, to: f.archive)
            let result = try ImportService.shared.importFromFile(f.archive, password: archivePassword)
            XCTAssertEqual(result.tasks.first?.text, "Early backup")
        }
    }
}
