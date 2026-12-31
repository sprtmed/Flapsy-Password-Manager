import Foundation
import CryptoKit
import Darwin

/// The salt in FLPV is part of the same atomic file as the ciphertext. salt.dat
/// is required only by old headerless vaults and is repaired after authentication.
struct VaultFile {
    let bytes: Data
    let version: VaultKeyVersion
    let salt: Data
    private let headerSize: Int
    var revision: SHA256.Digest { SHA256.hash(data: bytes) }

    init(_ data: Data, legacySalt: () throws -> Data) throws {
        bytes = data
        guard data.starts(with: "FLPV".utf8) else {
            guard data.count > 28 else { throw EncryptionError.integrityCheckFailed }
            version = .v1
            headerSize = 0
            salt = try legacySalt()
            return
        }
        guard data.count > 40 + 28 else { throw EncryptionError.integrityCheckFailed }
        let number = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 4, as: UInt32.self).bigEndian }
        guard let known = VaultKeyVersion(rawValue: number) else {
            throw EncryptionError.unsupportedVaultVersion(number)
        }
        version = known
        headerSize = 40
        salt = Data(data[8..<40])
    }

    static func encode(_ vault: VaultData, using key: SymmetricKey, salt: Data,
                       version: VaultKeyVersion) throws -> Data {
        guard salt.count == 32 else { throw EncryptionError.saltCorrupted }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        var json = try encoder.encode(vault)
        defer { json.resetBytes(in: 0..<json.count) }
        var result = Data("FLPV".utf8)
        withUnsafeBytes(of: version.rawValue.bigEndian) { result.append(contentsOf: $0) }
        result.append(salt)
        result.append(try EncryptionService.shared.encrypt(json, using: key))
        let tag = HMAC<SHA256>.authenticationCode(for: result, using: EncryptionService.hmacKey(for: key))
        result.append(contentsOf: tag)
        return result
    }

    /// Check the full HMAC before decoding. Old files have no outer HMAC and
    /// must still authenticate the entire remaining payload with AES-GCM.
    func open(using key: SymmetricKey) throws -> VaultData {
        let payload = bytes.dropFirst(headerSize)
        let hasRoomForTag = headerSize > 0 && payload.count > 28 + 32
        let validTag = hasRoomForTag && HMAC<SHA256>.isValidAuthenticationCode(
            bytes.suffix(32), authenticating: bytes.dropLast(32), using: EncryptionService.hmacKey(for: key))
        let ciphertext = validTag ? payload.dropLast(32) : payload
        var json: Data
        do {
            json = try EncryptionService.shared.decrypt(Data(ciphertext), using: key)
        } catch {
            // Distinguish a damaged outer tag on an otherwise authenticated
            // record from a rejected credential. Never decode the former.
            if validTag || (hasRoomForTag && (try? EncryptionService.shared.decrypt(
                Data(payload.dropLast(32)), using: key)) != nil) {
                throw EncryptionError.integrityCheckFailed
            }
            // GCM cannot otherwise distinguish a wrong key from damaged ciphertext.
            throw EncryptionError.invalidPassword
        }
        defer { json.resetBytes(in: 0..<json.count) }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(VaultData.self, from: json)
        } catch {
            throw EncryptionError.integrityCheckFailed
        }
    }
}

/// A dedicated allocation gives mlock a stable address. This is best-effort
/// protection for the long-lived session key, not for incidental Swift copies.
final class SessionKey {
    private let buffer: UnsafeMutableRawPointer
    private let pinned: Bool
    private let size = Int(getpagesize())

    init(_ key: SymmetricKey) {
        precondition(key.bitCount == 256)
        let memory = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: size)
        buffer = memory
        pinned = mlock(memory, size) == 0
        key.withUnsafeBytes { memory.copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
    }

    var value: SymmetricKey {
        SymmetricKey(data: UnsafeRawBufferPointer(start: buffer, count: 32))
    }

    deinit {
        memset_s(buffer, size, 0, size)
        if pinned { munlock(buffer, size) }
        buffer.deallocate()
    }
}
