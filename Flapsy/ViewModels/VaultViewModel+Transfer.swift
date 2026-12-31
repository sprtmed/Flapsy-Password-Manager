import Foundation

extension VaultViewModel {
    func startExportBackup() {
        guard isUnlocked, !isChangingPassword, !isExporting else { return }
        cancelExport()
        showExportSheet = true
    }

    func exportEncryptedBackup() { export(.encryptedBackup) }
    func exportCSV() { export(.csv) }

    private func export(_ format: ExportService.ExportFormat) {
        guard isUnlocked, showExportSheet, !isChangingPassword, !isExporting else { return }
        exportError = ""
        let master = exportMasterPassword
        exportMasterPassword = ""
        let backupPassword = exportPasswordInput
        if format == .encryptedBackup {
            if let message = PasswordPolicy.problem(backupPassword, confirmation: exportPasswordConfirm) {
                exportError = message
                return
            }
            guard backupPassword != master else {
                exportError = "Use a separate backup password."
                return
            }
        } else if !csvExportConfirmed {
            exportError = "Confirm the plaintext export warning."
            return
        }

        let request = UUID()
        exportID = request
        isExporting = true
        verifyCurrentPassword(master) { [weak self] message in
            self?.finishExport(request, error: message)
        } onSuccess: { [weak self] _ in
            guard let self, self.exportID == request else { return }
            // Native panels can run a nested event loop. Lock or cancellation
            // while the chooser is open must revoke this authorization.
            guard let destination = self.chooseExportFile(format) else {
                self.finishExport(request, error: "")
                return
            }
            guard self.isUnlocked, self.exportID == request else { return }
            guard !self.storage.isProtectedDestination(destination) else {
                self.finishExport(request, error: "Choose a location outside the live vault folder.")
                return
            }
            var snapshot = self.snapshot()
            snapshot.items = self.activeItems
            snapshot.notes = self.activeNotes
            self.exportPasswordInput = ""
            self.exportPasswordConfirm = ""
            self.encodeExport(snapshot, format: format, password: backupPassword, to: destination, request: request)
        }
    }

    private func encodeExport(_ snapshot: VaultData, format: ExportService.ExportFormat, password: String,
                              to destination: URL, request: UUID) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                switch format {
                case .encryptedBackup:
                    return try ExportService.shared.encryptedBackup(vault: snapshot, password: password)
                case .csv:
                    return try ExportService.shared.csvData(items: snapshot.items, notes: snapshot.notes)
                }
            }
            DispatchQueue.main.async {
                guard let self, self.isUnlocked, self.exportID == request else { return }
                do {
                    try PrivateFile.write(result.get(), to: destination)
                    self.cancelExport()
                    if format == .encryptedBackup { self.settingsViewModel?.lastBackupDate = Date() }
                    self.settingsViewModel?.showExportSuccess = true
                    self.persistVault()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                        self?.settingsViewModel?.showExportSuccess = false
                    }
                } catch {
                    self.finishExport(request, error: error.localizedDescription)
                }
            }
        }
    }

    private func finishExport(_ request: UUID, error: String) {
        guard exportID == request else { return }
        isExporting = false
        exportID = nil
        exportError = error
    }

    func cancelExport() {
        if isExporting { authorizationID = nil }
        exportID = nil
        isExporting = false
        showExportSheet = false
        exportMasterPassword = ""
        csvExportConfirmed = false
        exportPasswordInput = ""
        exportPasswordConfirm = ""
        exportError = ""
    }

    func startImport() {
        guard isUnlocked, !isImporting else { return }
        cancelImport()
        let session = sessionID
        guard let url = chooseImportFile(), isUnlocked, sessionID == session else { return }
        pendingImportURL = url
        showImportPreview = true
        if ["knox", "flapsy"].contains(url.pathExtension.lowercased()) {
            importPreview = ImportService.ImportResult(format: .knoxBackup)
        } else {
            loadImport(url, password: nil)
        }
    }

    func decryptKnoxBackup(password: String) {
        guard isUnlocked, showImportPreview, !isImporting, let url = pendingImportURL else { return }
        loadImport(url, password: password)
    }

    private func loadImport(_ url: URL, password: String?) {
        let request = UUID()
        importID = request
        importError = ""
        isImporting = true
        importProgress = password == nil ? "Reading file…" : "Decrypting backup…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try ImportService.shared.importFromFile(url, password: password) { message in
                    DispatchQueue.main.async {
                        guard let self, self.importID == request else { return }
                        self.importProgress = message
                    }
                }
            }
            DispatchQueue.main.async {
                guard let self, self.isUnlocked, self.importID == request else { return }
                self.isImporting = false
                self.importProgress = ""
                self.importID = nil
                do {
                    let preview = try result.get()
                    self.importPreview = preview
                    if !preview.hasContent { self.importError = "No records found." }
                } catch {
                    self.importError = error.localizedDescription
                }
            }
        }
    }

    func confirmImport() {
        guard isUnlocked, showImportPreview, !isImporting, let preview = importPreview,
              preview.hasContent else { return }
        let merged = preview.merging(into: snapshot(), assigning: importCategory)
        do {
            // Publish all record types together, and only after the save succeeds.
            try storage.saveVault(merged)
            items = merged.items
            notes = merged.notes
            tasks = merged.tasks
            categories = merged.categories
            noteTags = merged.noteTags
            markSaved(merged.settings)
            migrateSecureNotesToNotes()
            cancelImport()
            settingsViewModel?.showImportSuccess = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                self?.settingsViewModel?.showImportSuccess = false
            }
        } catch {
            importError = "Could not save the import. \(error.localizedDescription)"
        }
    }

    func cancelImport() {
        importID = nil
        showImportPreview = false
        isImporting = false
        importPreview = nil
        importError = ""
        importProgress = ""
        importCategory = ""
        pendingImportURL = nil
    }
}

extension ImportService.ImportResult {
    /// A native backup preserves distinct records by identity. Merging a second
    /// time never overwrites local edits, settings or device authentication.
    func merging(into local: VaultData, assigning category: String) -> VaultData {
        var merged = local
        let incoming = format == .knoxBackup ? items :
            ImportService.shared.deduplicateItems(incoming: items, existing: local.items)
        let categoryMap = Self.mergeDefinitions(categories, into: &merged.categories)
        let tagMap = Self.mergeDefinitions(appNoteTags, into: &merged.noteTags)
        var itemIDs = Set(local.items.map(\.id))
        for var item in incoming where itemIDs.insert(item.id).inserted {
            item.category = category.isEmpty ? (categoryMap[item.category] ?? item.category) : category
            merged.items.append(item)
        }
        var taskIDs = Set(local.tasks.map(\.id))
        merged.tasks += tasks.filter { taskIDs.insert($0.id).inserted }
        var noteIDs = Set(local.notes.map(\.id))
        for var note in appNotes where noteIDs.insert(note.id).inserted {
            if let tag = note.tag { note.tag = tagMap[tag] ?? tag }
            merged.notes.append(note)
        }
        return merged
    }

    private static func mergeDefinitions(_ incoming: [VaultCategory],
                                         into existing: inout [VaultCategory]) -> [String: String] {
        var mapping: [String: String] = [:]
        for var definition in incoming where mapping[definition.key] == nil {
            let source = definition.key
            if let known = existing.first(where: { $0.id == definition.id }) {
                mapping[source] = known.key
                continue
            }
            if let taken = existing.first(where: { $0.key == source }) {
                if taken.label == definition.label && taken.color == definition.color {
                    mapping[source] = source
                    continue
                }
                definition.key = UUID().uuidString
            }
            mapping[source] = definition.key
            existing.append(definition)
        }
        return mapping
    }
}
