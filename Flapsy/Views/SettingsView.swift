import SwiftUI
import ServiceManagement

struct SettingsView: View {
    @EnvironmentObject var settings: SettingsViewModel
    @EnvironmentObject var vault: VaultViewModel
    @Environment(\.theme) var theme

    @State private var idleDraft: Double?
    @State private var clipboardDraft: Double?
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                settingsGroup("Appearance") {
                    themeToggle
                    rowDivider
                    menuBarIconPicker
                    rowDivider
                    topNavSection
                    rowDivider
                    dueTasksMenuBarSection
                }

                settingsGroup("General") {
                    launchAtLoginSection
                    rowDivider
                    keepWindowOpenSection
                    rowDivider
                    UpdateSettingsView()
                }

                settingsGroup("Security & Privacy") {
                    autoLockSection
                    rowDivider
                    touchIDSection
                    rowDivider
                    requireAuthToEditSection
                    rowDivider
                    clipboardSection
                    rowDivider
                    breachCheckSection
                    rowDivider
                    deleteConfirmSection
                }

                settingsGroup("Vault") {
                    openURLCopySection
                    rowDivider
                    browserDomainSection
                    rowDivider
                    favoritesDefaultSection
                    rowDivider
                    defaultSortSection
                    rowDivider
                    expandNotesSection
                }

                secretKeySection
                changePasswordSection
                backupReminder
                dataSection
                SecuritySummaryView()
                vaultLocation
                dangerZoneSection
            }
            .padding(16)
        }
        .transition(.move(edge: .bottom).combined(with: .opacity))
    }

    // MARK: - Grouped card container

    /// A titled card grouping related settings rows (rows separated by `rowDivider`).
    private func settingsGroup<Content: View>(_ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title.uppercased())
                .font(.ui(10.5, weight: .bold))
                .tracking(0.7)
                .foregroundColor(theme.textFaint)
                .padding(.leading, 4)

            VStack(spacing: 0) {
                content()
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 2)
            .background(theme.cardBg)
            .cornerRadius(12)
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(theme.cardBorder, lineWidth: 1)
            )
        }
    }

    /// Hairline divider between rows inside a settings card.
    private var rowDivider: some View {
        Divider()
            .overlay(theme.cardBorder)
            .padding(.vertical, 6)
    }

    // MARK: - Launch at Login

    private var launchAtLoginSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "sunrise.fill")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentYellow)
                    Text("Launch at Login")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: Binding(
                    get: { launchAtLogin },
                    set: { newValue in
                        do {
                            if newValue {
                                try SMAppService.mainApp.register()
                            } else {
                                try SMAppService.mainApp.unregister()
                            }
                            launchAtLogin = newValue
                        } catch {
                            launchAtLogin = SMAppService.mainApp.status == .enabled
                        }
                    }
                ))
            }
            .padding(.vertical, 4)
            Text("Automatically start Flapsy when you log in to your Mac.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Theme Toggle

    private var themeToggle: some View {
        HStack {
            HStack(spacing: 8) {
                Text(settings.isDarkMode ? "\u{1F319}" : "\u{2600}\u{FE0F}")
                    .font(.system(size: 16))
                Text(settings.isDarkMode ? "Dark Mode" : "Light Mode")
                    .font(.ui(13))
                    .foregroundColor(theme.text)
            }
            Spacer()
            FlapsyToggle(
                isOn: Binding(
                    get: { !settings.isDarkMode },
                    set: { _ in settings.toggleTheme() }
                ),
                accentColor: Color(hex: "f59e0b")
            )
        }
    }

    // MARK: - Keep Window Open

    private var keepWindowOpenSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "pin.fill")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentYellow)
                    Text("Keep Window Open")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: $settings.keepWindowOpen)
            }
            .padding(.vertical, 4)
            Text("Window stays visible when you click outside. Toggle per session with the pin button.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Menu Bar Icon Picker

    private var menuBarIconPicker: some View {
        VStack(alignment: .leading, spacing: 10) {
            FormLabel("MENU BAR ICON")
            HStack(spacing: 8) {
                ForEach(MenuBarIconOption.allOptions) { opt in
                    let isSelected = settings.menuBarIcon == opt.id
                    Button(action: { settings.selectMenuBarIcon(opt) }) {
                        Image(systemName: opt.sfSymbol)
                            .font(.system(size: 16, weight: .medium))
                            .foregroundColor(isSelected ? theme.accentBlueLt : theme.textSecondary)
                            .frame(maxWidth: .infinity)
                            .frame(height: 40)
                            .background(isSelected ? theme.activeBg : theme.fieldBg)
                            .cornerRadius(10)
                            .overlay(
                                RoundedRectangle(cornerRadius: 10)
                                    .stroke(
                                        isSelected ? theme.focusBorder : theme.inputBorder,
                                        lineWidth: 1
                                    )
                            )
                    }
                    .buttonStyle(.hand)
                }
            }
        }
    }

    // MARK: - Auto-Lock

    private var autoLockSection: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Auto-Lock")
                    .font(.ui(13))
                    .foregroundColor(theme.text)
                Spacer()
                FlapsyToggle(isOn: Binding(get: { settings.autoLockEnabled }, set: { enabled in
                    if enabled { settings.autoLockEnabled = true }
                    else { vault.requestApproval(.disableAutoLock) }
                }))
            }
            .padding(.vertical, 10)

            if settings.autoLockEnabled {
                VStack(spacing: 6) {
                    HStack {
                        Text("Timer")
                            .font(.ui(11))
                            .foregroundColor(theme.textFaint)
                        Spacer()
                        Text("\(Int(idleDraft ?? settings.autoLockMinutes)) min")
                            .font(.ui(12, weight: .semibold))
                            .foregroundColor(theme.accentBlueLt)
                    }
                    Slider(value: Binding(get: { idleDraft ?? settings.autoLockMinutes },
                                          set: { idleDraft = $0 }), in: 1...30, step: 1) { editing in
                        guard !editing, let value = idleDraft else { return }
                        idleDraft = nil
                        vault.setIdleMinutes(Int(value))
                    }
                    .tint(theme.accentBlue)
                    HStack {
                        Text("1m")
                            .font(.ui(9))
                            .foregroundColor(theme.textGhost)
                        Spacer()
                        Text("30m")
                            .font(.ui(9))
                            .foregroundColor(theme.textGhost)
                    }
                }
                .padding(.leading, 4)
            }
        }
    }

    // MARK: - Touch ID

    private var touchIDSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "touchid")
                        .font(.system(size: 16))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Touch ID")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                if vault.isEnrollingTouchID {
                    ProgressView().controlSize(.small)
                        .accessibilityLabel("Setting up Touch ID")
                } else if vault.canUseTouchID {
                    FlapsyToggle(isOn: Binding(
                        get: { settings.biometricEnabled },
                        set: { newValue in
                            if newValue {
                                vault.enableBiometric()
                            } else {
                                vault.disableBiometric()
                            }
                        }
                    ))
                }
            }
            .padding(.vertical, 10)

            if !vault.canUseTouchID {
                Text("Touch ID is not available on this device")
                    .font(.ui(10))
                    .foregroundColor(theme.textFaint)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    // MARK: - Require Auth to Edit

    private var requireAuthToEditSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "lock.shield")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Require authentication to edit")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: Binding(get: { settings.requireAuthToEdit }, set: { enabled in
                    if enabled { settings.requireAuthToEdit = true }
                    else { vault.requestApproval(.disableEditCheck) }
                }))
            }
            .padding(.vertical, 4)
            Text("Requires a fresh check when editing a login that has a password. Copy and reveal are separate actions.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Breach Check

    private var breachCheckSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.shield.fill")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentRed)
                    Text("Breach Detection")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: Binding(
                    get: { settings.breachCheckEnabled },
                    set: { newValue in
                        settings.breachCheckEnabled = newValue
                        if newValue { vault.runBreachCheck() } else { vault.stopBreachCheck() }
                    }
                ))
            }
            .padding(.vertical, 4)
            Text("Checks login passwords on unlock. Only five-character hash prefixes go to Have I Been Pwned. See Health for coverage.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Secret Key

    private var secretKeySection: some View {
        VStack(alignment: .leading, spacing: 10) {
            FormLabel("SECRET KEY")
            VStack(alignment: .leading, spacing: 10) {
                Label(vault.secretStorageDescription, systemImage: "lock.shield")
                    .font(.ui(12, weight: .medium))
                    .foregroundColor(theme.text)
                Text("Keep your Emergency Kit separate from your vault. Enter your master password to reveal the key for 30 seconds.")
                    .font(.ui(11))
                    .foregroundColor(theme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                if vault.needsKeyStorageRetry {
                    Button("Retry saving Secret Key…") { vault.requestApproval(.retryKeyStorage) }
                        .buttonStyle(.hand)
                        .font(.ui(12, weight: .semibold))
                        .foregroundColor(theme.accentYellow)
                }
                Button(action: { vault.requestApproval(.revealSecret) }) {
                    Label("Reveal Secret Key", systemImage: "eye")
                        .font(.ui(12, weight: .semibold))
                        .foregroundColor(theme.accentBlueLt)
                        .padding(.vertical, 4)
                }
                .buttonStyle(.hand)
                .disabled(vault.needsKeyStorageRetry)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(theme.fieldBg)
            .cornerRadius(10)
        }
    }

    // MARK: - Change Password

    private var changePasswordSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            FormLabel("CHANGE PASSWORD")

            // Current password
            ZStack(alignment: .leading) {
                if vault.changeOldPassword.isEmpty {
                    Text("Current password")
                        .font(.ui(13))
                        .foregroundColor(theme.textMuted)
                        .padding(10)
                }
                SecureField("", text: $vault.changeOldPassword)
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

            // New password
            VStack(alignment: .leading, spacing: 5) {
                ZStack(alignment: .leading) {
                    if vault.changeNewPassword.isEmpty {
                        Text("New password · \(PasswordPolicy.minimum)+ characters")
                            .font(.ui(13))
                            .foregroundColor(theme.textMuted)
                            .padding(10)
                    }
                    SecureField("", text: $vault.changeNewPassword)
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

                // Strength bar
                if !vault.changeNewPassword.isEmpty {
                    let strength = vault.changeNewPasswordStrength
                    HStack(spacing: 8) {
                        GeometryReader { geo in
                            ZStack(alignment: .leading) {
                                RoundedRectangle(cornerRadius: 2)
                                    .fill(theme.fieldBg)
                                RoundedRectangle(cornerRadius: 2)
                                    .fill(PasswordStrength.color(for: strength))
                                    .frame(width: geo.size.width * CGFloat(strength) / 100)
                                    .animation(.easeInOut(duration: 0.3), value: strength)
                            }
                        }
                        .frame(height: 4)

                        Text("\(PasswordStrength.label(for: strength)) \(strength)%")
                            .font(.ui(10, weight: .semibold))
                            .foregroundColor(PasswordStrength.color(for: strength))
                            .fixedSize()
                    }
                }
            }

            // Confirm new password
            VStack(alignment: .leading, spacing: 5) {
                ZStack(alignment: .leading) {
                    if vault.changeConfirmPassword.isEmpty {
                        Text("Confirm new password")
                            .font(.ui(13))
                            .foregroundColor(theme.textMuted)
                            .padding(10)
                    }
                    SecureField("", text: $vault.changeConfirmPassword)
                        .textFieldStyle(.plain)
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                        .padding(10)
                }
                .background(theme.inputBg)
                .cornerRadius(8)
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(
                            !vault.changeConfirmPassword.isEmpty && vault.changeConfirmPassword != vault.changeNewPassword
                                ? theme.accentRed : theme.inputBorder,
                            lineWidth: 1
                        )
                )

                if !vault.changeConfirmPassword.isEmpty {
                    if vault.changeConfirmPassword == vault.changeNewPassword {
                        Text("\u{2713} Passwords match")
                            .font(.ui(10))
                            .foregroundColor(theme.accentGreen)
                    } else {
                        Text("\u{2715} Passwords do not match")
                            .font(.ui(10))
                            .foregroundColor(theme.accentRed)
                    }
                }
            }

            // Error
            if !vault.changePasswordError.isEmpty {
                Text(vault.changePasswordError)
                    .font(.ui(11))
                    .foregroundColor(theme.accentRed)
            }

            // Success
            if vault.changePasswordSuccess {
                Text("Password updated. Set up Touch ID again if needed.")
                    .font(.ui(11))
                    .foregroundColor(theme.accentGreen)
            }

            // Submit button
            Button(action: { vault.changePassword() }) {
                HStack(spacing: 6) {
                    if vault.isChangingPassword {
                        ProgressView()
                            .controlSize(.small)
                            .tint(.white)
                        Text("Updating...")
                            .font(.ui(13, weight: .semibold))
                            .foregroundColor(.white)
                    } else {
                        Image(systemName: "key.fill")
                            .font(.system(size: 12))
                            .foregroundColor(.white)
                        Text("Update Password")
                            .font(.ui(13, weight: .semibold))
                            .foregroundColor(.white)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(
                    LinearGradient(
                        colors: [Color(hex: "3b82f6"), Color(hex: "2563eb")],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .cornerRadius(10)
                .opacity(vault.isChangingPassword ? 0.7 : 1)
            }
            .buttonStyle(.hand)
            .disabled(vault.isChangingPassword)
        }
    }

    // MARK: - Clipboard

    private var clipboardSection: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Clear Clipboard")
                    .font(.ui(13))
                    .foregroundColor(theme.text)
                Spacer()
                FlapsyToggle(isOn: Binding(get: { settings.clipboardClearEnabled }, set: { enabled in
                    if enabled { settings.clipboardClearEnabled = true }
                    else { vault.requestApproval(.disableClipboardClear) }
                }))
            }
            .padding(.vertical, 10)

            if settings.clipboardClearEnabled {
                VStack(spacing: 6) {
                    HStack {
                        Text("After")
                            .font(.ui(11))
                            .foregroundColor(theme.textFaint)
                        Spacer()
                        Text("\(Int(clipboardDraft ?? settings.clipboardClearSeconds))s")
                            .font(.ui(12, weight: .semibold))
                            .foregroundColor(theme.accentBlueLt)
                    }
                    Slider(value: Binding(get: { clipboardDraft ?? settings.clipboardClearSeconds },
                                          set: { clipboardDraft = $0 }), in: 5...120, step: 5) { editing in
                        guard !editing, let value = clipboardDraft else { return }
                        clipboardDraft = nil
                        vault.setClipboardSeconds(Int(value))
                    }
                    .tint(theme.accentBlue)
                    HStack {
                        Text("5s")
                            .font(.ui(9))
                            .foregroundColor(theme.textGhost)
                        Spacer()
                        Text("120s")
                            .font(.ui(9))
                            .foregroundColor(theme.textGhost)
                    }
                }
                .padding(.leading, 4)
            }
        }
    }

    // MARK: - Open URL + Copy Password

    private var openURLCopySection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.up.forward.app")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Open URL + Copy Password")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: Binding(get: { settings.openURLCopyPassword }, set: { enabled in
                    if enabled { vault.requestApproval(.enableOpenAndCopy) }
                    else { settings.openURLCopyPassword = false }
                }))
            }
            .padding(.vertical, 4)
            Text("Shows a launch button that copies the password and opens the URL in your browser.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Search Current Browser Site

    private var browserDomainSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "safari")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Search Current Browser Site")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: Binding(get: { settings.fillSearchFromBrowser }, set: { enabled in
                    if enabled { vault.requestApproval(.enableBrowserSearch) }
                    else {
                        settings.fillSearchFromBrowser = false
                        vault.clearBrowserContext()
                    }
                }))
            }
            .padding(.vertical, 4)
            Text("When opened from Safari or Chrome, pre-fills the search with the site's domain. macOS asks once per browser for permission.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Default Favorites Filter

    private var favoritesDefaultSection: some View {
        HStack {
            HStack(spacing: 8) {
                Text("\u{2605}")
                    .font(.system(size: 16))
                    .foregroundColor(Color(hex: "fbbf24"))
                Text("Default Favorites Filter")
                    .font(.ui(13))
                    .foregroundColor(theme.text)
            }
            Spacer()
            FlapsyToggle(isOn: $settings.defaultFavoritesFilter)
        }
        .padding(.vertical, 4)
    }

    // MARK: - Default Sort

    private var defaultSortSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.up.arrow.down")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Default Sort")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
            }
            .padding(.vertical, 4)
            HStack(spacing: 4) {
                ForEach(SortOption.allCases, id: \.self) { option in
                    Button(action: { settings.defaultSortOption = option }) {
                        Text(option.rawValue)
                            .font(.ui(10, weight: .medium))
                            .foregroundColor(settings.defaultSortOption == option ? theme.accentBlueLt : theme.textMuted)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(settings.defaultSortOption == option ? theme.pillBg : theme.fieldBg)
                            .cornerRadius(8)
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(settings.defaultSortOption == option ? theme.accentBlue.opacity(0.27) : theme.inputBorder, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.hand)
                }
            }
            Text("Sort order applied when the vault is unlocked.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 2)
        }
    }

    // MARK: - Always Expand Notes

    private var expandNotesSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.up.left.and.arrow.down.right")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Always Expand Notes")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: $settings.alwaysExpandNotes)
            }
            .padding(.vertical, 4)
            Text("Notes always open in full-height expanded view.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Top Navigation (Notes / To-Do as icons)

    private var topNavSection: some View {
        VStack(spacing: 10) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "note.text")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Notes in top bar")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: $settings.showNotesInTopBar)
            }
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "checklist")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("To-Do in top bar")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: $settings.showTodoInTopBar)
            }
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "timer")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Pomodoro in top bar")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: $settings.showPomodoroInTopBar)
            }
            Text("Show Notes / To-Do / Pomodoro as their own icon in the top bar instead of inside the … menu.")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Due Tasks in Menu Bar

    private var dueTasksMenuBarSection: some View {
        VStack(spacing: 4) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "checklist")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentBlueLt)
                    Text("Due tasks in menu bar")
                        .font(.ui(13))
                        .foregroundColor(theme.text)
                }
                Spacer()
                FlapsyToggle(isOn: $settings.showDueTasksInMenuBar)
            }
            .padding(.vertical, 4)
            Text("Shows how many To-Do tasks are due today or overdue next to the menu bar icon (while unlocked).")
                .font(.ui(10))
                .foregroundColor(theme.textFaint)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Delete Confirmation

    private var deleteConfirmSection: some View {
        HStack {
            HStack(spacing: 8) {
                Image(systemName: "trash")
                    .font(.system(size: 14))
                    .foregroundColor(theme.accentRed)
                Text("Confirm Before Delete")
                    .font(.ui(13))
                    .foregroundColor(theme.text)
            }
            Spacer()
            FlapsyToggle(isOn: $settings.confirmBeforeDelete)
        }
        .padding(.vertical, 4)
    }

    // MARK: - Backup Reminder

    private var backupReminder: some View {
        Group {
            if settings.lastBackupDate == nil || Date().timeIntervalSince(settings.lastBackupDate!) > 30 * 24 * 60 * 60 {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 14))
                        .foregroundColor(theme.accentYellow)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(settings.lastBackupDate == nil ? "No backup yet" : "Backup overdue")
                            .font(.ui(12, weight: .semibold))
                            .foregroundColor(theme.accentYellow)
                        Text(backupReminderText)
                            .font(.ui(10))
                            .foregroundColor(theme.textFaint)
                    }
                    Spacer()
                    Button(action: { vault.startExportBackup() }) {
                        Text("Backup")
                            .font(.ui(11, weight: .medium))
                            .foregroundColor(theme.accentBlueLt)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(theme.accentBlue.opacity(0.1))
                            .cornerRadius(6)
                    }
                    .buttonStyle(.hand)
                }
                .padding(12)
                .background(theme.accentYellow.opacity(0.06))
                .cornerRadius(10)
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(theme.accentYellow.opacity(0.2), lineWidth: 1)
                )
            }
        }
    }

    private var backupReminderText: String {
        guard let date = settings.lastBackupDate else {
            return "Export an encrypted backup to protect your data."
        }
        let days = Int(Date().timeIntervalSince(date) / (24 * 60 * 60))
        return "Last backup was \(days) day\(days == 1 ? "" : "s") ago."
    }

    // MARK: - Import / Export

    private var dataSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            FormLabel("DATA")
            VStack(spacing: 6) {
                Button(action: { vault.startImport() }) {
                    HStack(spacing: 10) {
                        Text("\u{1F4E5}")
                            .font(.system(size: 16))
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Import")
                                .font(.ui(13, weight: .medium))
                                .foregroundColor(theme.text)
                            Text("1Password, CSV, JSON, Bitwarden")
                                .font(.ui(10))
                                .foregroundColor(theme.textFaint)
                        }
                        Spacer()
                        if settings.showImportSuccess {
                            Text("\u{2713} Imported")
                                .font(.ui(11))
                                .foregroundColor(theme.accentGreen)
                        } else {
                            Text("\u{203A}")
                                .font(.system(size: 14))
                                .foregroundColor(theme.textGhost)
                        }
                    }
                    .padding(12)
                    .background(theme.fieldBg)
                    .cornerRadius(8)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(theme.inputBorder, lineWidth: 1)
                    )
                }
                .buttonStyle(.hand)
                .disabled(vault.isImporting)

                Button(action: { vault.startExportBackup() }) {
                    HStack(spacing: 10) {
                        Text("\u{1F4E4}")
                            .font(.system(size: 16))
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Export")
                                .font(.ui(13, weight: .medium))
                                .foregroundColor(theme.text)
                            Text("Encrypted backup or CSV")
                                .font(.ui(10))
                                .foregroundColor(theme.textFaint)
                        }
                        Spacer()
                        if settings.showExportSuccess {
                            Text("\u{2713} Exported")
                                .font(.ui(11))
                                .foregroundColor(theme.accentGreen)
                        } else {
                            Text("\u{203A}")
                                .font(.system(size: 14))
                                .foregroundColor(theme.textGhost)
                        }
                    }
                    .padding(12)
                    .background(theme.fieldBg)
                    .cornerRadius(8)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(theme.inputBorder, lineWidth: 1)
                    )
                }
                .buttonStyle(.hand)
            }
        }
    }

    // MARK: - Vault Location

    private var vaultLocation: some View {
        VStack(alignment: .leading, spacing: 4) {
            FormLabel("VAULT LOCATION")
            Text(vault.storage.vaultFilePath)
                .font(.ui(11))
                .foregroundColor(theme.textFaint)
                .lineLimit(nil)
        }
        .padding(12)
        .background(theme.cardBg)
        .cornerRadius(8)
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(theme.cardBorder, lineWidth: 1)
        )
    }

    // MARK: - Danger Zone

    private var dangerZoneSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            FormLabel("DANGER ZONE")

            VStack(alignment: .leading, spacing: 12) {
                Text("Delete this Mac’s active vault and rolling backup. Recovery folders and separate backups will remain. This cannot be undone.")
                    .font(.ui(10))
                    .foregroundColor(theme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)

                if vault.showResetConfirmation {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Type DELETE to confirm:")
                            .font(.ui(11, weight: .semibold))
                            .foregroundColor(theme.accentRed)

                        ZStack(alignment: .leading) {
                            if vault.resetConfirmText.isEmpty {
                                Text("DELETE")
                                    .font(.ui(13))
                                    .foregroundColor(theme.textGhost)
                                    .padding(10)
                            }
                            TextField("", text: $vault.resetConfirmText)
                                .textFieldStyle(.plain)
                                .font(.ui(13))
                                .foregroundColor(theme.accentRed)
                                .padding(10)
                        }
                        .background(theme.inputBg)
                        .cornerRadius(8)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(theme.accentRed.opacity(0.5), lineWidth: 1)
                        )

                        HStack(spacing: 8) {
                            Button(action: { vault.cancelReset() }) {
                                Text("Cancel")
                                    .font(.ui(12, weight: .medium))
                                    .foregroundColor(theme.textSecondary)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .background(theme.fieldBg)
                                    .cornerRadius(8)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 8)
                                            .stroke(theme.inputBorder, lineWidth: 1)
                                    )
                            }
                            .buttonStyle(.hand)

                            Button(action: { vault.resetVault() }) {
                                Text("Delete Everything")
                                    .font(.ui(12, weight: .semibold))
                                    .foregroundColor(.white)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .background(
                                        vault.resetConfirmText == "DELETE"
                                            ? Color(hex: "dc2626")
                                            : Color(hex: "dc2626").opacity(0.3)
                                    )
                                    .cornerRadius(8)
                            }
                            .buttonStyle(.hand)
                            .disabled(vault.resetConfirmText != "DELETE")
                        }
                    }
                } else {
                    Button(action: { vault.showResetConfirmation = true }) {
                        HStack(spacing: 8) {
                            Image(systemName: "trash.fill")
                                .font(.system(size: 12))
                            Text("Delete All Data")
                                .font(.ui(13, weight: .semibold))
                        }
                        .foregroundColor(theme.accentRed)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(theme.accentRed.opacity(0.1))
                        .cornerRadius(10)
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .stroke(theme.accentRed.opacity(0.3), lineWidth: 1)
                        )
                    }
                    .buttonStyle(.hand)
                }
            }
        }
        .padding(14)
        .background(theme.cardBg)
        .cornerRadius(10)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(theme.accentRed.opacity(0.3), lineWidth: 1)
        )
    }
}

struct UpdateSettingsView: View {
    @EnvironmentObject var settings: SettingsViewModel
    @EnvironmentObject var updateCheck: UpdateCheckService
    @Environment(\.theme) var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "arrow.down.circle")
                    .font(.system(size: 14))
                    .foregroundColor(theme.accentBlueLt)
                Text("Automatic Update Checks")
                    .font(.ui(13))
                    .foregroundColor(theme.text)
                Spacer(minLength: 4)
                FlapsyToggle(isOn: $settings.checkForUpdates)
                    .accessibilityRepresentation {
                        Toggle("Automatic Update Checks", isOn: $settings.checkForUpdates)
                    }
            }
            Text(settings.checkForUpdates
                 ? "Checks GitHub at launch, every six hours, and when you return after 15 minutes."
                 : "Automatic checks are off. Use the button below for a one-time GitHub check.")
                .font(.ui(11))
                .foregroundColor(theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Button(action: updateCheck.checkNow) {
                HStack(spacing: 6) {
                    if updateCheck.status == .checking {
                        ProgressView().controlSize(.small)
                        Text("Checking GitHub…")
                    } else {
                        Image(systemName: "arrow.clockwise")
                        Text("Check for Updates Now")
                    }
                }
                .font(.ui(12, weight: .semibold))
                .foregroundColor(theme.accentInk)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .background(theme.accentBlueLt.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                .contentShape(Rectangle())
            }
            .buttonStyle(.hand)
            .disabled(updateCheck.status == .checking)
            .accessibilityIdentifier("check-for-updates-now")
            feedback
                .font(.ui(11, weight: .medium))
                .fixedSize(horizontal: false, vertical: true)
            if let version = updateCheck.latestVersion {
                Button {
                    NSWorkspace.shared.open(UpdateCheckService.downloadURL)
                } label: {
                    Label("View v\(version) on GitHub", systemImage: "arrow.up.right.square")
                        .font(.ui(12, weight: .semibold))
                        .foregroundColor(theme.accentInk)
                }
                .buttonStyle(.hand)
            }
        }
        .padding(.top, 4)
        .padding(.bottom, 10)
    }

    @ViewBuilder private var feedback: some View {
        switch updateCheck.status {
        case .idle, .checking:
            Text("Installed version \(updateCheck.currentVersion)")
                .foregroundColor(theme.textSecondary)
        case .upToDate:
            HStack(spacing: 5) {
                Image(systemName: "checkmark.circle.fill").foregroundColor(theme.accentGreen)
                Text("Flapsy v\(updateCheck.currentVersion) is up to date.").foregroundColor(theme.text)
            }
        case .available:
            Text("Update available. Download and install it manually.")
                .foregroundColor(theme.textSecondary)
        case .failed:
            Text("Couldn’t check GitHub. Check your connection and try again.")
                .foregroundColor(theme.text)
        case .limited(let until):
            Text("GitHub limited requests. Try again after \(until.formatted(date: .abbreviated, time: .shortened)).")
                .foregroundColor(theme.text)
        }
    }
}

/// Mirrors the running configuration. Hardware support alone does not mean
/// Touch ID is enabled or a Secret Key is hardware-wrapped.
struct SecuritySummaryView: View {
    @EnvironmentObject var settings: SettingsViewModel
    @EnvironmentObject var vault: VaultViewModel
    @Environment(\.theme) var theme
    @State private var expanded = false

    init(expanded: Bool = false) { _expanded = State(initialValue: expanded) }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            FormLabel("SECURITY")
            VStack(spacing: 7) {
                securityRow("Idle lock", value: settings.autoLockEnabled ? "\(Int(settings.autoLockMinutes)) min" : "Off")
                securityRow("Sleep and user switch", value: "Lock")
                securityRow("Touch ID", value: !vault.canUseTouchID ? "Unavailable" :
                                (settings.biometricEnabled && vault.hasQuickUnlock ? "On · biometric key" : "Off"))
                securityRow("Edit login check", value: settings.requireAuthToEdit ? "On" : "Off")
                securityRow("Clipboard", value: settings.clipboardDelay.map { "Clear in \($0)s" } ?? "Timer off")
                securityRow("Secret Key", value: vault.secretStorageDescription)
                securityRow("Export", value: "Master password")
                securityRow("Breach check", value: settings.breachCheckEnabled ? "On" : "Off")
                securityRow("Update checks", value: settings.checkForUpdates ? "Automatic" : "Manual only")
                securityRow("Network", value: settings.networkDescription)

                Divider()
                DisclosureGroup("Technical details", isExpanded: $expanded) {
                    VStack(spacing: 7) {
                        securityRow("Encryption", value: "AES-256-GCM")
                        securityRow("Argon2id", value: "128 MiB · 3 passes · 4 lanes")
                        securityRow("Secret Key", value: "128-bit + HKDF")
                        securityRow("Key memory", value: "Best-effort pin and wipe")
                        securityRow("Anti-debug", value: "Release builds")
                        securityRow("File permissions", value: "Owner-only writes")
                        securityRow("Salt check", value: "SHA-256 corruption check")
                        securityRow("Failed attempts", value: "Persistent retry delay")
                        securityRow("New passwords", value: "\(PasswordPolicy.minimum)+ characters")
                        securityRow("Vault storage", value: "Local")
                        securityRow("New vault writes", value: "HMAC-SHA256")
                        securityRow("Password history", value: "Up to 20 changes")
                    }
                    .padding(.top, 8)
                }
                .font(.ui(11, weight: .medium))
                .foregroundColor(theme.textSecondary)
                .padding(.top, 3)
            }
        }
        .padding(14)
        .background(theme.cardBg)
        .cornerRadius(10)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(theme.cardBorder, lineWidth: 1)
        )
    }

    private func securityRow(_ label: String, value: String) -> some View {
        HStack {
            Text("\u{25C8} \(label)")
                .font(.ui(11))
                .foregroundColor(theme.textFaint)
            Spacer()
            Text(value)
                .font(.ui(11, weight: .medium))
                .foregroundColor(theme.textSecondary)
        }
    }
}
