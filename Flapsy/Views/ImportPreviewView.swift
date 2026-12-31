import SwiftUI

struct ImportPreviewView: View {
    @EnvironmentObject var vault: VaultViewModel
    @Environment(\.theme) var theme

    @State private var backupPassword: String = ""

    private var isKnoxBackup: Bool {
        vault.importPreview?.format == .knoxBackup
    }

    private var needsDecryption: Bool {
        isKnoxBackup
            && vault.importPreview?.hasContent != true
    }

    var body: some View {
        VStack(spacing: 16) {
            // Header
            HStack {
                Text("\u{1F4E5} Import Preview")
                    .font(.ui(14, weight: .bold))
                    .foregroundColor(theme.text)
                Spacer()
                Button(action: { vault.cancelImport() }) {
                    Text("\u{2715}")
                        .font(.system(size: 14))
                        .foregroundColor(theme.textMuted)
                }
                .buttonStyle(.hand)
            }

            if vault.isImporting && !needsDecryption {
                // Show progress during parsing or confirming
                importProgressSection
            } else if needsDecryption {
                // Knox backup needs password to decrypt
                backupPasswordSection
            } else if let preview = vault.importPreview, preview.hasContent {
                // Show parsed item counts
                itemPreview(preview)
            }

            // Error message
            if !vault.importError.isEmpty {
                Text("\u{2715} \(vault.importError)")
                    .font(.ui(11))
                    .foregroundColor(theme.accentRed)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(16)
    }

    // MARK: - Import Progress

    private var importProgressSection: some View {
        VStack(spacing: 14) {
            ProgressView()
                .scaleEffect(0.9)
                .progressViewStyle(.circular)

            Text(vault.importProgress.isEmpty ? "Importing\u{2026}" : vault.importProgress)
                .font(.ui(12))
                .foregroundColor(theme.textSecondary)
                .animation(.none, value: vault.importProgress)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
    }

    // MARK: - Backup Password

    private var backupPasswordSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("This is an encrypted Flapsy backup. Enter the export password to decrypt it.")
                .font(.ui(12))
                .foregroundColor(theme.textSecondary)

            ZStack(alignment: .leading) {
                if backupPassword.isEmpty {
                    Text("Backup password")
                        .font(.ui(13))
                        .foregroundColor(theme.textMuted)
                        .padding(10)
                }
                SecureField("", text: $backupPassword)
                    .accessibilityLabel("Backup password")
                    .textFieldStyle(.plain)
                    .font(.ui(13))
                    .foregroundColor(theme.text)
                    .padding(10)
            }
            .background(theme.inputBg)
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(theme.inputBorder, lineWidth: 1)
            )
            .onSubmit { vault.decryptKnoxBackup(password: backupPassword); backupPassword = "" }

            Button(action: { vault.decryptKnoxBackup(password: backupPassword); backupPassword = "" }) {
                HStack(spacing: 6) {
                    if vault.isImporting {
                        ProgressView()
                            .scaleEffect(0.7)
                            .progressViewStyle(.circular)
                        Text("Decrypting\u{2026}")
                            .font(.system(size: 13, weight: .semibold))
                    } else {
                        Image(systemName: "lock.open.fill")
                            .font(.system(size: 12))
                        Text("Decrypt")
                            .font(.system(size: 13, weight: .semibold))
                    }
                }
                .foregroundColor(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(
                    LinearGradient(
                        colors: [Color(hex: "3b82f6"), Color(hex: "2563eb")],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .cornerRadius(8)
            }
            .buttonStyle(.hand)
            .disabled(backupPassword.isEmpty || vault.isImporting)
        }
    }

    // MARK: - Item Preview

    private func itemPreview(_ preview: ImportService.ImportResult) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            // Format detected
            HStack(spacing: 8) {
                Text("Format:")
                    .font(.ui(11))
                    .foregroundColor(theme.textFaint)
                Text(preview.format.rawValue)
                    .font(.ui(11, weight: .medium))
                    .foregroundColor(theme.accentBlueLt)
            }

            // Item counts
            VStack(spacing: 6) {
                if !preview.tasks.isEmpty {
                    countRow(icon: "✓", label: "Tasks", count: preview.tasks.count)
                }
                if !preview.categories.isEmpty {
                    countRow(icon: "◇", label: "Categories", count: preview.categories.count)
                }
                if !preview.appNoteTags.isEmpty {
                    countRow(icon: "#", label: "Note tags", count: preview.appNoteTags.count)
                }
                if preview.loginCount > 0 {
                    countRow(icon: "\u{1F511}", label: "Logins", count: preview.loginCount)
                }
                if preview.cardCount > 0 {
                    countRow(icon: "\u{1F4B3}", label: "Cards", count: preview.cardCount)
                }
                if preview.noteCount > 0 {
                    countRow(icon: "\u{1F4DD}", label: "Notes", count: preview.noteCount)
                }
                if preview.appNoteCount > 0 {
                    countRow(icon: "\u{1F5D2}", label: "App Notes", count: preview.appNoteCount)
                }
            }
            .padding(12)
            .background(theme.fieldBg)
            .cornerRadius(8)

            // Total
            let totalUnits = preview.totalCount + preview.appNoteCount + preview.tasks.count + preview.categories.count + preview.appNoteTags.count
            Text("Found \(totalUnits) item\(totalUnits == 1 ? "" : "s") to import")
                .font(.ui(12))
                .foregroundColor(theme.textSecondary)

            // Duplicate info
            if isKnoxBackup {
                Text("Merge new records by ID. Existing records and settings on this Mac stay unchanged.")
                    .font(.ui(11))
                    .foregroundColor(theme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            let dupeCount = isKnoxBackup ? 0 : preview.totalCount - ImportService.shared.deduplicateItems(
                incoming: preview.items, existing: vault.items
            ).count
            if dupeCount > 0 {
                Text("\(dupeCount) duplicate\(dupeCount == 1 ? "" : "s") will be skipped")
                    .font(.ui(11))
                    .foregroundColor(theme.textMuted)
            }

            // Category picker
            if !preview.items.isEmpty { categoryPicker }

            // Action buttons
            HStack(spacing: 8) {
                Button(action: { vault.cancelImport() }) {
                    Text("Cancel")
                        .font(.ui(13, weight: .medium))
                        .foregroundColor(theme.textSecondary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(theme.fieldBg)
                        .cornerRadius(8)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(theme.inputBorder, lineWidth: 1)
                        )
                }
                .buttonStyle(.hand)
                .disabled(vault.isImporting)

                Button(action: { vault.confirmImport() }) {
                    Text(isKnoxBackup ? "Merge backup" : "Import All")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(
                            LinearGradient(
                                colors: [Color(hex: "3b82f6"), Color(hex: "2563eb")],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .cornerRadius(8)
                        .opacity(vault.isImporting ? 0.5 : 1.0)
                }
                .buttonStyle(.hand)
                .disabled(vault.isImporting)
            }
        }
    }

    // MARK: - Category Picker

    private var categoryPicker: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text("ASSIGN CATEGORY")
                .font(.ui(10, weight: .medium))
                .foregroundColor(theme.textFaint)

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 4) {
                    // "Keep original" option
                    Button(action: { vault.importCategory = "" }) {
                        Text("Keep original")
                            .font(.ui(12))
                            .foregroundColor(vault.importCategory.isEmpty ? theme.accentBlueLt : theme.textMuted)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 6)
                            .background(vault.importCategory.isEmpty ? theme.pillBg : Color.clear)
                            .cornerRadius(20)
                            .overlay(
                                RoundedRectangle(cornerRadius: 20)
                                    .stroke(
                                        vault.importCategory.isEmpty ? theme.accentBlue.opacity(0.27) : theme.inputBorder,
                                        lineWidth: 1
                                    )
                            )
                    }
                    .buttonStyle(.hand)

                    ForEach(vault.categories) { cat in
                        Button(action: { vault.importCategory = cat.key }) {
                            HStack(spacing: 5) {
                                Circle()
                                    .fill(Color(hex: cat.color))
                                    .frame(width: 8, height: 8)
                                Text(cat.label)
                                    .font(.ui(12))
                                    .foregroundColor(vault.importCategory == cat.key ? theme.accentBlueLt : theme.textMuted)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 6)
                            .background(vault.importCategory == cat.key ? theme.pillBg : Color.clear)
                            .cornerRadius(20)
                            .overlay(
                                RoundedRectangle(cornerRadius: 20)
                                    .stroke(
                                        vault.importCategory == cat.key ? theme.accentBlue.opacity(0.27) : theme.inputBorder,
                                        lineWidth: 1
                                    )
                            )
                        }
                        .buttonStyle(.hand)
                    }
                }
            }
        }
    }

    private func countRow(icon: String, label: String, count: Int) -> some View {
        HStack {
            Text(icon)
                .font(.system(size: 14))
            Text(label)
                .font(.ui(13))
                .foregroundColor(theme.text)
            Spacer()
            Text("\(count)")
                .font(.ui(13, weight: .semibold))
                .foregroundColor(theme.accentBlueLt)
        }
    }
}
