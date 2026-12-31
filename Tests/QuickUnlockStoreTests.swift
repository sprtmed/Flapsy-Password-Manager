import XCTest
import CryptoKit
import Security

/// Exercises the actual lookup/delete/save code with no production Keychain
/// access. All records and returned statuses are local to a single test.
private final class ShortcutRecords {
    let service = "test." + UUID().uuidString
    let old = "vault-derived-key"
    let current = "vault-quick-unlock-se-v1"
    var records: [String: Data] = [:]
    var deletes: [String] = []
    var lookupError: OSStatus?
    var deletionStatus: OSStatus = errSecSuccess
    var keepOnDelete = false
    var modifyError: OSStatus?
    var readWrongBytes = false
    var addCount = 0

    private func account(_ query: QuickUnlockStore.Query) -> String {
        XCTAssertEqual(query[kSecClass as String] as? String, kSecClassGenericPassword as String)
        XCTAssertEqual(query[kSecAttrService as String] as? String, service)
        XCTAssertEqual(query[kSecUseDataProtectionKeychain as String] as? Bool, false)
        XCTAssertNil(query[kSecAttrSynchronizable as String])
        XCTAssertNil(query[kSecAttrAccessGroup as String])
        let name = query[kSecAttrAccount as String] as? String ?? ""
        XCTAssertTrue([current, old].contains(name))
        return name
    }

    var operations: QuickUnlockStore.Operations {
        .init(copy: { query, result in
            let name = self.account(query)
            if name == self.old {
                XCTAssertNil(query[kSecReturnData as String])
                XCTAssertNil(result, "Legacy lookups must only ask whether an entry exists")
            }
            if let error = self.lookupError { return error }
            guard let data = self.records[name] else { return errSecItemNotFound }
            if let result {
                XCTAssertEqual(query[kSecReturnData as String] as? Bool, true)
                result.pointee = (self.readWrongBytes ? Data() : data) as CFData
            }
            return errSecSuccess
        }, add: { query in
            let name = self.account(query)
            XCTAssertEqual(name, self.current)
            self.addCount += 1
            guard self.records[name] == nil else { return errSecDuplicateItem }
            self.records[name] = query[kSecValueData as String] as? Data
            return errSecSuccess
        }, update: { query, fields in
            let name = self.account(query)
            XCTAssertEqual(name, self.current)
            if let error = self.modifyError { return error }
            guard self.records[name] != nil else { return errSecItemNotFound }
            self.records[name] = fields[kSecValueData as String] as? Data
            return errSecSuccess
        }, delete: { query in
            let name = self.account(query)
            XCTAssertNil(query[kSecReturnData as String])
            XCTAssertNil(query[kSecValueData as String])
            self.deletes.append(name)
            if !self.keepOnDelete { self.records.removeValue(forKey: name) }
            return self.deletionStatus
        })
    }

    var store: QuickUnlockStore { QuickUnlockStore(service: service, operations: operations) }
}

final class QuickUnlockStoreTests: XCTestCase {
    func testMissingLegacyEntryNeverTriggersProblematicDeleteOrRollsBackEnrollment() throws {
        let f = ShortcutRecords()
        f.deletionStatus = errSecMissingEntitlement
        try f.store.retireLegacy()
        let data = Data("verified test envelope".utf8)
        try f.store.save(data)
        try f.store.retireLegacy()
        XCTAssertEqual(try f.store.envelope(), data)
        XCTAssertTrue(f.deletes.isEmpty)
    }

    func testCleanupUsesVerifiedAbsenceEvenIfReportedStatusIsStale() throws {
        for status in [errSecSuccess, errSecItemNotFound, errSecMissingEntitlement] {
            let f = ShortcutRecords()
            let unrelated = Data("untouched".utf8)
            f.records = [f.old: Data(repeating: 3, count: 32), f.current: unrelated, "vault-secret-key": unrelated]
            f.deletionStatus = status
            try f.store.retireLegacy()
            try f.store.retireLegacy()
            XCTAssertEqual(f.deletes, [f.old])
            XCTAssertEqual(f.records, [f.current: unrelated, "vault-secret-key": unrelated])
        }
    }

    func testPersistingLegacyRecordNeverCountsAsSuccess() {
        for status in [errSecAuthFailed, errSecMissingEntitlement, errSecItemNotFound, errSecSuccess] {
            let f = ShortcutRecords()
            f.records[f.old] = Data()
            f.keepOnDelete = true
            f.deletionStatus = status
            XCTAssertThrowsError(try f.store.retireLegacy()) { error in
                let expected: QuickUnlockIssue = [errSecSuccess, errSecItemNotFound].contains(status)
                    ? .stillPresent(legacy: true) : .legacy(status)
                XCTAssertEqual(error as? QuickUnlockIssue, expected)
            }
        }
    }

    func testUnreadableLegacyRecordStopsBeforeHardwareAuthAndWritesNothing() throws {
        let f = ShortcutRecords()
        let prefs = try XCTUnwrap(UserDefaults(suiteName: f.service))
        defer { prefs.removePersistentDomain(forName: f.service) }
        let service = KeychainService(service: f.service, preferences: prefs, operations: f.operations)
        for code in [errSecInteractionNotAllowed, errSecMissingEntitlement, errSecAuthFailed] {
            f.lookupError = code
            var saved: Bool?
            service.enroll(SymmetricKey(size: .bits256)) { saved = $0 }
            XCTAssertEqual(saved, false)
            XCTAssertEqual(service.lastIssue, .legacy(code))
            XCTAssertTrue(service.lastIssue?.message.contains(String(code)) == true)
            XCTAssertFalse(service.isEnabled)
            XCTAssertTrue(f.deletes.isEmpty && f.records.isEmpty)
        }
    }

    func testSaveUpdatesInPlaceAndRefusesDeniedUpdateOrInvalidReadback() throws {
        let f = ShortcutRecords()
        try f.store.save(Data([1]))
        try f.store.save(Data([2]))
        XCTAssertEqual(f.addCount, 1)
        XCTAssertEqual(f.records[f.current], Data([2]))
        f.modifyError = errSecAuthFailed
        XCTAssertThrowsError(try f.store.save(Data([3]))) {
            XCTAssertEqual($0 as? QuickUnlockIssue, .write(errSecAuthFailed))
        }
        XCTAssertEqual(f.records[f.current], Data([2]))
        XCTAssertTrue(f.deletes.isEmpty)
        f.modifyError = nil
        f.readWrongBytes = true
        XCTAssertThrowsError(try f.store.save(Data([4]))) {
            XCTAssertEqual($0 as? QuickUnlockIssue, .verification)
        }
        XCTAssertNil(f.records[f.current])
    }

    func testDisableAttemptsBothRecordsAndReportsUnconfirmedRemoval() throws {
        let f = ShortcutRecords()
        let prefs = try XCTUnwrap(UserDefaults(suiteName: f.service))
        defer { prefs.removePersistentDomain(forName: f.service) }
        let service = KeychainService(service: f.service, preferences: prefs, operations: f.operations)
        f.records = [f.old: Data(), f.current: Data()]
        f.keepOnDelete = true
        prefs.set(true, forKey: "com.knox.biometricSEEnabled")
        XCTAssertFalse(service.disable())
        XCTAssertFalse(prefs.bool(forKey: "com.knox.biometricSEEnabled"))
        XCTAssertEqual(f.deletes, [f.old, f.current])
        XCTAssertEqual(service.lastIssue, .stillPresent(legacy: false))
        f.keepOnDelete = false
        XCTAssertTrue(service.disable())
        XCTAssertTrue(f.records.isEmpty)
        XCTAssertNil(service.lastIssue)
    }
}
