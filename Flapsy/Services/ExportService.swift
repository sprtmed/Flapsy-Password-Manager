import Foundation
import AppKit
import CryptoKit
import UniformTypeIdentifiers

/// Handles exporting vault data as encrypted .knox backup or plaintext CSV.
final class ExportService {
    static let shared = ExportService()

    private init() {}

    // MARK: - Types

    enum ExportFormat: String, CaseIterable {
        case encryptedBackup = "Encrypted Backup (.knox)"
        case csv             = "CSV (Unencrypted)"
    }

    enum ExportError: Error, LocalizedError {
        case encryptionFailed
        case writeFailed
        case cancelled
        case noItems

        var errorDescription: String? {
            switch self {
            case .encryptionFailed: return "Failed to encrypt backup"
            case .writeFailed: return "Failed to write file"
            case .cancelled: return "Export cancelled"
            case .noItems: return "No items to export"
            }
        }
    }

    // MARK: - Save Panel

    func showSavePanel(format: ExportFormat) -> URL? {
        let panel = NSSavePanel()
        panel.title = "Export Vault"
        panel.canCreateDirectories = true

        switch format {
        case .encryptedBackup:
            panel.nameFieldStringValue = "knox-backup"
            panel.allowedContentTypes = [UTType(filenameExtension: "knox") ?? .data]
            panel.message = "Choose where to save your encrypted backup"
        case .csv:
            panel.nameFieldStringValue = "knox-export.csv"
            panel.allowedContentTypes = [.commaSeparatedText]
            panel.message = "Warning: CSV files are not encrypted"
        }

        guard panel.runModal() == .OK else { return nil }
        return panel.url
    }

    // MARK: - Export Encrypted Backup

    /// Creates an encrypted .knox backup file using Argon2id key derivation.
    ///
    /// Version 3 format (password-only — no Secret Key needed for restore):
    ///   4 bytes: magic "FLPY"
    ///   4 bytes: version (UInt32 big-endian, 3)
    ///   32 bytes: salt
    ///   remaining: AES-256-GCM encrypted VaultData JSON
    ///
    /// Key derivation: Argon2id(password, salt) → 256-bit AES key
    func encryptedBackup(vault: VaultData, password: String) throws -> Data {
        guard !vault.items.isEmpty || !vault.notes.isEmpty || !vault.tasks.isEmpty ||
                !vault.categories.isEmpty || !vault.noteTags.isEmpty else { throw ExportError.noItems }

        // Generate a fresh salt
        let salt = EncryptionService.shared.generateSalt(byteCount: 32)

        // Derive key using Argon2id only (no Secret Key — backup is self-contained)
        guard var argon2Output = Argon2Service.shared.deriveKey(from: password, salt: salt) else {
            throw ExportError.encryptionFailed
        }
        let key = SymmetricKey(data: argon2Output)
        argon2Output.resetBytes(in: 0..<argon2Output.count)

        // Encode vault to JSON
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        var json = try encoder.encode(vault)
        defer { json.resetBytes(in: 0..<json.count) }

        // Encrypt
        let encrypted = try EncryptionService.shared.encrypt(json, using: key)

        // Build file: magic + version + salt + encrypted
        var fileData = Data()
        fileData.append("FLPY".data(using: .ascii)!)  // 4 bytes magic

        var version = UInt32(3).bigEndian
        fileData.append(Data(bytes: &version, count: 4))  // 4 bytes version

        fileData.append(salt)  // 32 bytes salt
        fileData.append(encrypted)  // encrypted payload

        return fileData
    }

    // MARK: - Export CSV

    /// Exports all vault items, plus Notes-app notes as `note` rows, as a CSV file.
    func csvData(items: [VaultItem], notes: [Note] = []) throws -> Data {
        guard !items.isEmpty || !notes.isEmpty else { throw ExportError.noItems }

        return FlapsyCSV.encode(items: items, notes: notes)
    }
}
