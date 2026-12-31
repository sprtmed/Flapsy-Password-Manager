import Foundation
import Darwin

/// A same-directory temporary file, private from its first byte. The only commit
/// point is rename(2). A failed write cannot truncate an existing destination.
enum PrivateFile {
    static func prepareDirectory(_ directory: URL) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw error() }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw error() }
        guard info.st_uid == geteuid() else { throw CocoaError(.fileWriteNoPermission) }
        if info.st_mode & 0o7777 != 0o700 {
            guard fchmod(fd, 0o700) == 0, fstat(fd, &info) == 0 else { throw error() }
            guard info.st_mode & 0o7777 == 0o700 else { throw CocoaError(.fileWriteNoPermission) }
        }
    }

    /// Delete one file only. Never recurse into an unexpected directory at
    /// a vault or sidecar path, even during an explicitly confirmed reset.
    static func remove(_ file: URL, ifPresent: Bool = false) throws {
        guard file.isFileURL else { throw CocoaError(.fileWriteUnsupportedScheme) }
        if unlink(file.path) != 0 && !(ifPresent && errno == ENOENT) { throw error() }
    }

    // POSIX permissions and Apple's Data Protection are independent. Set
    // the protection class on the empty, owner-only file before writing any
    // data. FileManager.createFile can silently ignore this attribute.
    private static func protect(_ url: URL) throws {
        let key = URLResourceKey.volumeSupportsFileProtectionKey
        let values = try url.resourceValues(forKeys: [key])
        guard let supported = values.allValues[key] as? Bool else {
            throw CocoaError(.fileWriteUnknown)
        }
        guard supported else { return }
        let manager = FileManager.default
        try manager.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
        let attributes = try manager.attributesOfItem(atPath: url.path)
        guard attributes[.protectionKey] as? FileProtectionType == .complete else {
            throw CocoaError(.fileWriteNoPermission)
        }
    }

    static func write(_ data: Data, to destination: URL, replace: Bool = true,
                      verify: ((Data) throws -> Void)? = nil) throws {
        guard destination.isFileURL else { throw CocoaError(.fileWriteUnsupportedScheme) }
        let temp = destination.deletingLastPathComponent()
            .appendingPathComponent(".flapsy-\(UUID().uuidString).tmp")
        let fd = open(temp.path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw error() }
        var committed = false
        defer {
            close(fd)
            if !committed { unlink(temp.path) }
        }

        guard fchmod(fd, 0o600) == 0 else { throw error() }
        try protect(temp)
        try data.withUnsafeBytes { bytes in
            var written = 0
            while written < bytes.count {
                let size = Darwin.write(fd, bytes.baseAddress!.advanced(by: written), bytes.count - written)
                if size == -1 && errno == EINTR { continue }
                guard size > 0 else { throw error() }
                written += size
            }
        }
        guard fsync(fd) == 0 else { throw error() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_size == data.count, info.st_mode & 0o777 == 0o600 else {
            throw CocoaError(.fileWriteUnknown)
        }
        if let verify {
            let staged = try Data(contentsOf: temp)
            guard staged == data else { throw CocoaError(.fileWriteUnknown) }
            try verify(staged)
        }
        let status = replace ? rename(temp.path, destination.path)
                             : renamex_np(temp.path, destination.path, UInt32(RENAME_EXCL))
        guard status == 0 else { throw error() }
        committed = true
    }

    private static func error() -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
}
