import XCTest
import CryptoKit
import Security

/// Records never leave this dictionary. Where available, the wrapping
/// operation uses the Mac's Secure Enclave without biometric interaction.
private final class MemorySecretRecords: SecretKeyRecords {
    var values: [SecretRecord: Data] = [:]
    var unreadable: SecretRecord?
    var unwriteable: SecretRecord?
    var undeletable: SecretRecord?
    var loseNextWrite: SecretRecord?

    func read(_ record: SecretRecord) throws -> Data? {
        if record == unreadable { throw EncryptionError.secretKeyStorageFailed }
        return values[record]
    }

    func save(_ data: Data, for record: SecretRecord) throws {
        if record == unwriteable { throw EncryptionError.secretKeyStorageFailed }
        if loseNextWrite == record {
            loseNextWrite = nil
            values[record] = nil
        } else { values[record] = data }
    }

    func remove(_ record: SecretRecord) throws {
        if record == undeletable { throw EncryptionError.secretKeyStorageFailed }
        values[record] = nil
    }
}

final class SecretKeyTests: XCTestCase {
    // Independent control using Apple's API, with no Flapsy code, prompt or
    // persistent record. isAvailable can be true even while macOS denies key
    // creation. All other errors fail the test and are never treated as skips.
    private func canCreateDeviceKey() throws -> Bool {
        try XCTSkipUnless(SecureEnclave.isAvailable, "Secure Enclave hardware required")
        let access = try XCTUnwrap(SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil))
        do {
            _ = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
            return true
        } catch let error as NSError where error.domain == NSOSStatusErrorDomain &&
                error.code == Int(errSecInteractionNotAllowed) {
            return false
        }
    }

    func testProvisioningFollowsDeviceAccessAndNeverDowngrades() throws {
        let canCreate = try canCreateDeviceKey()
        let records = MemorySecretRecords()
        let service = SecretKeyService(records: records)
        let key = service.generateSecretKey()
        XCTAssertEqual(service.storeSecretKey(key), canCreate)
        XCTAssertNil(records.values[.plain])
        if canCreate {
            XCTAssertNotNil(records.values[.wrapped])
            XCTAssertEqual(SecretKeyService(records: records).retrieveSecretKey(), key)
        } else {
            XCTAssertTrue(records.values.isEmpty)
            records.values[.plain] = key
            XCTAssertFalse(service.storeSecretKey(service.generateSecretKey()))
            service.migrateToSecureEnclaveIfNeeded()
            XCTAssertEqual(records.values[.plain], key)
            XCTAssertNil(records.values[.wrapped])
        }
        XCTAssertTrue(service.deleteSecretKey())
        XCTAssertTrue(records.values.isEmpty)
    }

    func testFallbackChecksLengthsAndDistinguishesReadErrorsFromMissingItems() {
        let records = MemorySecretRecords()
        let service = SecretKeyService(records: records, useHardware: false)
        XCTAssertEqual(service.storageDescription, "Unavailable")
        XCTAssertFalse(service.storeSecretKey(Data()))
        let key = service.generateSecretKey()
        XCTAssertTrue(service.storeSecretKey(key))
        XCTAssertEqual(service.storageDescription, "Keychain")
        records.unreadable = .wrapped
        XCTAssertEqual(service.storageDescription, "Unknown")
        XCTAssertFalse(service.storeSecretKey(service.generateSecretKey()))
        XCTAssertTrue(service.retrieveSecretKey() == key)
        records.unreadable = nil
        records.unwriteable = .plain
        XCTAssertFalse(service.storeSecretKey(service.generateSecretKey()))
        XCTAssertTrue(service.retrieveSecretKey() == key)
        records.undeletable = .plain
        XCTAssertFalse(service.deleteSecretKey())
        records.undeletable = nil
        XCTAssertTrue(service.deleteSecretKey())
        XCTAssertTrue(records.values.isEmpty)
    }

    func testInaccessibleDeviceKeyNeverProvisionsAnUnwrappedSecret() throws {
        try XCTSkipUnless(SecureEnclave.isAvailable, "Secure Enclave hardware required")
        let records = MemorySecretRecords()
        let service = SecretKeyService(records: records)
        records.unreadable = .device
        let existing = service.generateSecretKey()
        XCTAssertFalse(service.storeSecretKey(existing))
        XCTAssertTrue(records.values.isEmpty)
        records.values[.plain] = existing
        XCTAssertFalse(service.storeSecretKey(service.generateSecretKey()))
        XCTAssertEqual(records.values[.plain], existing)
        service.migrateToSecureEnclaveIfNeeded()
        XCTAssertEqual(service.retrieveSecretKey(), existing)
        XCTAssertNil(records.values[.wrapped])
    }

    func testSecureEnclaveMigrationReadbackReopenAndLegacyTag() throws {
        try XCTSkipUnless(try canCreateDeviceKey(), "Unlock the Mac to verify hardware migration")
        let records = MemorySecretRecords()
        let service = SecretKeyService(records: records)
        let key = service.generateSecretKey()
        records.values[.plain] = key
        records.unwriteable = .device
        service.migrateToSecureEnclaveIfNeeded()
        XCTAssertEqual(service.storageDescription, "Keychain")
        records.unwriteable = nil
        records.loseNextWrite = .wrapped
        service.migrateToSecureEnclaveIfNeeded()
        XCTAssertTrue(records.values[.plain] == key)
        XCTAssertNil(records.values[.wrapped])
        records.undeletable = .plain
        service.migrateToSecureEnclaveIfNeeded()
        XCTAssertEqual(service.storageDescription, "Wrapped + Keychain copy")
        records.unreadable = .plain
        XCTAssertEqual(service.storageDescription, "Unknown")
        records.unreadable = nil
        records.undeletable = nil
        service.migrateToSecureEnclaveIfNeeded()
        XCTAssertNil(records.values[.plain])
        XCTAssertEqual(secretStatus(records), "Secure Enclave wrapped")
        XCTAssertTrue(SecretKeyService(records: records).retrieveSecretKey() == key)
        // v2.6.10 indexed its opaque representation by an application tag.
        records.values[.legacyDevice] = records.values.removeValue(forKey: .device)
        XCTAssertTrue(SecretKeyService(records: records).retrieveSecretKey() == key)
        XCTAssertTrue(service.deleteSecretKey())
        XCTAssertTrue(records.values.isEmpty)
    }

    func testWrappedStorageNeverSilentlyDowngradesAndRestoresPriorCopy() throws {
        try XCTSkipUnless(try canCreateDeviceKey(), "Unlock the Mac to verify hardware readback")
        let records = MemorySecretRecords()
        let service = SecretKeyService(records: records)
        let first = service.generateSecretKey()
        XCTAssertTrue(service.storeSecretKey(first))
        XCTAssertEqual(service.storageDescription, "Secure Enclave wrapped")
        XCTAssertNil(records.values[.plain])
        let unavailable = SecretKeyService(records: records, useHardware: false)
        XCTAssertFalse(unavailable.storeSecretKey(service.generateSecretKey()))
        XCTAssertNil(records.values[.plain])
        records.loseNextWrite = .wrapped
        XCTAssertFalse(service.storeSecretKey(service.generateSecretKey()))
        XCTAssertTrue(service.retrieveSecretKey() == first)
        XCTAssertNil(records.values[.plain])
    }

    private func secretStatus(_ records: MemorySecretRecords) -> String {
        SecretKeyService(records: records).storageDescription
    }
}
