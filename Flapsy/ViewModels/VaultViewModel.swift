import Foundation
import Combine
import CryptoKit
import os.log

private let logger = Logger(subsystem: "com.knox.app", category: "Vault")

enum AppScreen: Equatable {
    case lock
    case setup       // First-launch: create master password
    case vault
}

enum VaultPanel {
    case list
    case addNew
    case generator
    case tags
    case settings
    case health
    case pomodoro
    case notes
    case noteTags
    case trash
    case todo
}

/// A row in the Notes list, with an optional search snippet split into
/// `prefix` + `match` + `suffix` so the matched substring can be highlighted.
/// When there's no active search, `match`/`suffix` are empty and `prefix` holds
/// the note's normal preview line.
struct NoteListEntry: Identifiable {
    let note: Note
    let prefix: String
    let match: String
    let suffix: String
    var id: UUID { note.id }
}

enum SortOption: String, CaseIterable {
    case nameAsc = "A→Z"
    case nameDesc = "Z→A"
    case newestFirst = "Newest"
    case oldestFirst = "Oldest"
    case recentlyModified = "Modified"
}

/// "Save sachs.com to Goldman Sachs?" — offered after a password was copied from a
/// login that doesn't match the browser site (the user found it by hand).
struct SiteAliasOffer: Equatable {
    let itemID: UUID
    let itemName: String
    let domain: String
}

final class VaultViewModel: ObservableObject {
    // MARK: - App State
    @Published var currentScreen: AppScreen = .lock
    @Published var currentPanel: VaultPanel = .list
    @Published var isUnlocked: Bool = false
    @Published var isLoading: Bool = false

    // MARK: - Lock Screen
    @Published var masterPasswordInput: String = ""
    @Published var lockError: Bool = false
    @Published var lockErrorMessage: String = ""
    @Published var shakeError: Bool = false
    @Published var isLockedOut: Bool = false
    @Published var lockoutRemainingSeconds: Int = 0
    var lockoutTimer: Timer?
    var revealTimer: Timer?
    @Published var isInitialSecretDisplay = false
    @Published var securityNotice = ""
    @Published var needsKeyStorageRetry = false
    @Published var secretStorageDescription = "Unknown"
    var sessionID = UUID()
    var authorizationID: UUID?
    let retry: RetryState

    // MARK: - Secret Key Recovery (v2 vault, Keychain lost)
    @Published var needsSecretKeyRecovery: Bool = false
    @Published var secretKeyRecoveryInput: String = ""
    @Published var secretKeyRecoveryError: String = ""

    // MARK: - Secret Key Display (after creation or migration)
    @Published var showSecretKey: Bool = false
    @Published var displayedSecretKey: String = ""

    // MARK: - Setup Screen (first launch)
    @Published var setupPassword: String = ""
    @Published var setupConfirm: String = ""
    @Published var setupError: String = ""

    // MARK: - Vault Data
    @Published var items: [VaultItem] = [] {
        didSet { invalidateBreachResults(previous: oldValue) }
    }
    @Published var categories: [VaultCategory] = []

    // MARK: - To-Do (standalone To-Do mini-app)
    @Published var tasks: [TodoTask] = []
    @Published var todoStatus: TaskStatusFilter = .all
    @Published var todoFlagOnly: Bool = false
    @Published var todoScope: TaskDateScope = .anytime
    @Published var newTaskText: String = ""
    /// Set true to present the To-Do date-scope "Pick a date…" picker.
    @Published var showTodoScopeDatePicker: Bool = false
    /// The task whose date/repeat dropdown is open (anchored app card), if any.
    @Published var openTaskDateMenu: UUID? = nil
    /// The task whose "Pick a date…" calendar is open, if any.
    @Published var openTaskDatePicker: UUID? = nil

    // MARK: - Notes (standalone Notes mini-app)
    @Published var notes: [Note] = []
    @Published var noteTags: [VaultCategory] = []
    @Published var selectedNoteID: UUID? = nil
    @Published var noteSearchText: String = ""
    /// Set to true to focus the Notes list search field (consumed by NotesView).
    @Published var isNoteSearchFocused: Bool = false
    /// "Find in note" bar inside the note editor (here so Esc can close it).
    @Published var showFindInNote: Bool = false
    @Published var activeNoteTag: String = "all"
    @Published var showNoteFavoritesOnly: Bool = false
    /// Notes list order (same options as the vault list). Default: last edited first.
    @Published var noteSortOption: SortOption = .recentlyModified
    @Published var newNoteTagName: String = ""
    @Published var newNoteTagColor: String = VaultCategory.availableColors[0]

    // MARK: - Search & Filters
    @Published var searchText: String = "" {
        didSet { if searchText != oldValue { quickCopyID = nil } }
    }
    /// Site of the browser tab Flapsy was opened from (nil if not opened from a supported browser).
    /// Stays set while the window is open, even if the user edits the search.
    @Published var browserSite: BrowserSite? = nil {
        didSet {
            // New window session or different site: drop any pending "Save site?" offer
            if browserSite != oldValue {
                quickCopyID = nil
                siteAliasOffer = nil
                siteAliasOffersAsked = []
            }
        }
    }

    /// True while the search still shows the browser site's domain (pre-filled, untouched).
    var isSiteSearch: Bool {
        guard let site = browserSite else { return false }
        return searchText == site.domain
    }

    var refreshBrowserSite: ((@escaping (BrowserSite?) -> Void) -> Void)?
    private var quickCopyID: UUID?

    var readySiteMatch: VaultItem? { readySiteMatch(in: filteredItems) }

    func readySiteMatch(in results: [VaultItem]) -> VaultItem? {
        guard isUnlocked, settingsViewModel?.fillSearchFromBrowser == true,
              isSiteSearch, let site = browserSite, refreshBrowserSite != nil else { return nil }
        let logins = results.filter { $0.type == .login }
        guard logins.count == 1, let login = logins.first, !(login.password ?? "").isEmpty,
              site.authorizesShortcut(for: login),
              !activeItems.contains(where: { $0.id != login.id && site.authorizesShortcut(for: $0) })
        else { return nil }
        return login
    }

    func copyReadyPassword(_ id: UUID, selectionUnchanged: @escaping () -> Bool) {
        guard let refreshBrowserSite, let expected = browserSite, readySiteMatch?.id == id,
              selectedItemID == nil, currentPanel == .list, !isModalOverlayShown else { return }
        let request = UUID()
        quickCopyID = request
        refreshBrowserSite { [weak self] fresh in
            guard let self, self.quickCopyID == request, self.isUnlocked else { return }
            self.quickCopyID = nil
            guard fresh == expected, self.browserSite == expected, self.selectedItemID == nil,
                  self.currentPanel == .list, !self.isModalOverlayShown, selectionUnchanged(),
                  let login = self.readySiteMatch, login.id == id else {
                self.showToast("Site or selection changed. Nothing copied.")
                return
            }
            self.copyPassword(of: login, fieldName: "qa-pass-\(id)")
        }
    }

    func clearBrowserContext() {
        quickCopyID = nil
        refreshBrowserSite = nil
        browserSite = nil
    }

    @Published var typeFilter: ItemType? = nil
    @Published var activeCategory: String = "all"
    @Published var showFavoritesOnly: Bool = false
    @Published var sortOption: SortOption = .newestFirst

    // MARK: - Selection
    @Published var selectedItemID: UUID? = nil
    @Published var showPassword: Bool = false
    @Published var showCardNumber: Bool = false
    @Published var showCVV: Bool = false

    // MARK: - Copy Feedback
    @Published var copiedField: String? = nil

    // MARK: - Toast
    @Published var toastMessage: String? = nil
    /// The current toast offers Undo (see `undoTaskDeletion`).
    @Published var toastCanUndo: Bool = false
    private var toastWorkItem: DispatchWorkItem?
    /// Tasks removed by the last delete / Clear completed, with their original positions.
    private var deletedTasksForUndo: [(index: Int, task: TodoTask)] = []

    // MARK: - Learned Sites
    @Published var siteAliasOffer: SiteAliasOffer? = nil
    /// "itemID|domain" pairs already offered this window session (ask at most once).
    private var siteAliasOffersAsked: Set<String> = []

    // MARK: - Header/list dropdown menu (shared so the list sort chip and header buttons coordinate)
    @Published var openHeaderMenu: HeaderMenuKind? = nil

    // MARK: - Add New Item
    @Published var newType: ItemType = .login
    @Published var newName: String = ""
    @Published var newUrl: String = ""
    @Published var newUsername: String = ""
    @Published var newPassword: String = ""
    @Published var newCategory: String = ""
    @Published var showNewPassword: Bool = false
    @Published var newSaved: Bool = false
    @Published var newCardType: String = ""
    @Published var newCardHolder: String = ""
    @Published var newCardNumber: String = ""
    @Published var newExpiry: String = ""
    @Published var newCvv: String = ""
    @Published var newCardNotes: String = ""
    @Published var newNoteText: String = ""
    @Published var newTotpSecret: String = ""
    @Published var newLoginNotes: String = ""

    // MARK: - Expanded Note
    @Published var showExpandedNote: Bool = false
    var expandedNoteAutoOpened: Bool = false

    // MARK: - Edit Item
    @Published var isEditingItem: Bool = false {
        didSet { if !isEditingItem { clearEditDraft() } }
    }
    private var editingItemID: UUID?
    @Published var editName: String = ""
    @Published var editUrl: String = ""
    @Published var editUsername: String = ""
    @Published var editPassword: String = ""
    @Published var editCategory: String = ""
    @Published var editCardType: String = ""
    @Published var editCardHolder: String = ""
    @Published var editCardNumber: String = ""
    @Published var editExpiry: String = ""
    @Published var editCvv: String = ""
    @Published var editCardNotes: String = ""
    @Published var editNoteText: String = ""
    @Published var editTotpSecret: String = ""
    @Published var editLoginNotes: String = ""
    @Published var showEditPassword: Bool = false

    // MARK: - Category Manager
    @Published var newTagName: String = ""
    @Published var newTagColor: String = VaultCategory.availableColors[0]

    // MARK: - Import/Export
    @Published var importPreview: ImportService.ImportResult? = nil
    @Published var importError: String = ""
    @Published var isImporting: Bool = false
    @Published var importProgress: String = ""
    @Published var importCategory: String = ""  // "" = keep original, otherwise category key
    @Published var showImportPreview: Bool = false
    @Published var showExportSheet: Bool = false
    @Published var exportError: String = ""
    @Published var isExporting: Bool = false
    @Published var exportPasswordInput: String = ""
    @Published var exportPasswordConfirm: String = ""
    @Published var exportMasterPassword = ""
    var exportID: UUID?
    var importID: UUID?
    var pendingImportURL: URL?
    var chooseExportFile: (ExportService.ExportFormat) -> URL? = ExportService.shared.showSavePanel
    var chooseImportFile: () -> URL? = ImportService.shared.showOpenPanel
    @Published var csvExportConfirmed: Bool = false

    // MARK: - Change Password
    @Published var changeOldPassword: String = ""
    @Published var changeNewPassword: String = ""
    @Published var changeConfirmPassword: String = ""
    @Published var changePasswordError: String = ""
    @Published var changePasswordSuccess: Bool = false
    @Published var isChangingPassword: Bool = false

    // MARK: - Edit Re-authentication
    @Published var showReauthPrompt: Bool = false
    @Published var reauthPassword: String = ""
    @Published var reauthError: String = ""
    @Published var isReauthenticating: Bool = false
    @Published var pendingApproval: VaultApproval?

    // MARK: - Vault Reset
    @Published var showResetConfirmation: Bool = false
    @Published var resetConfirmText: String = ""
    @Published var isResetting: Bool = false

    // MARK: - Start Fresh (lock screen vault overwrite)
    @Published var showStartFreshConfirmation: Bool = false
    @Published var startFreshConfirmText: String = ""

    // MARK: - Biometric
    @Published var showBiometricPrompt: Bool = false
    @Published var isEnrollingTouchID = false
    @Published var biometricFailed: Bool = false
    @Published var showEnableBiometricPrompt: Bool = false

    // MARK: - Onboarding
    @Published var isOnboarding: Bool = false
    @Published var onboardingPasswordCreated: Bool = false

    // MARK: - Search
    @Published var isSearchFocused: Bool = false

    let storage: StorageService
    let quickUnlock: QuickUnlocking
    let clipboard: ClipboardService
    private var cancellables = Set<AnyCancellable>()
    private var autoSaveDebounce: AnyCancellable?
    private var settingsAutoSave: AnyCancellable?
    private var recordsChanged = false
    private var savedSettings: VaultSettings?

    /// Reference to settings VM so we can persist settings with vault
    weak var settingsViewModel: SettingsViewModel?

    // MARK: - Init

    init(storage: StorageService = .shared, quickUnlock: QuickUnlocking = KeychainService.shared,
         clipboard: ClipboardService = .shared, preferences: UserDefaults = .standard) {
        self.storage = storage
        self.quickUnlock = quickUnlock
        self.clipboard = clipboard
        self.retry = RetryState(preferences)
        checkFirstLaunch()
        renewLockoutTimer()
    }

    /// Determines whether to show lock screen or setup screen.
    /// Uses vaultFileExists (not vaultExists) so that a lost Keychain/salt
    /// still shows the lock screen instead of the setup screen.
    func checkFirstLaunch() {
        if storage.vaultFileExists {
            currentScreen = .lock
        } else {
            currentScreen = .setup
            isOnboarding = true
        }
    }


    // MARK: - Computed

    var selectedItem: VaultItem? {
        guard let id = selectedItemID else { return nil }
        return items.first { $0.id == id }
    }

    var activeItems: [VaultItem] {
        items.filter { $0.deletedAt == nil }
    }

    var trashedItems: [VaultItem] {
        items.filter { $0.deletedAt != nil }
            .sorted { ($0.deletedAt ?? .distantPast) > ($1.deletedAt ?? .distantPast) }
    }

    var trashedNotes: [Note] {
        notes.filter { $0.deletedAt != nil }
            .sorted { ($0.deletedAt ?? .distantPast) > ($1.deletedAt ?? .distantPast) }
    }

    /// Deleted items + deleted notes, for the Trash badge.
    var trashCount: Int {
        items.filter { $0.deletedAt != nil }.count + notes.filter { $0.deletedAt != nil }.count
    }

    var filteredItems: [VaultItem] {
        let filtered = activeItems.filter { item in
            let matchesCategory = activeCategory == "all" || item.category == activeCategory
            let matchesType = typeFilter == nil || item.type == typeFilter
            let matchesFavorite = !showFavoritesOnly || item.isFavorite
            return matchesCategory && matchesType && matchesFavorite
        }

        if searchText.isEmpty {
            return filtered.sorted { a, b in
                if a.isFavorite != b.isFavorite { return a.isFavorite }
                switch sortOption {
                case .nameAsc:
                    return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
                case .nameDesc:
                    return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedDescending
                case .newestFirst:
                    return a.createdAt > b.createdAt
                case .oldestFirst:
                    return a.createdAt < b.createdAt
                case .recentlyModified:
                    return a.modifiedAt > b.modifiedAt
                }
            }
        }

        return filtered.compactMap { item -> (VaultItem, Int)? in
            let query = searchText.lowercased()
            let nameLower = item.name.lowercased()
            let userLower = (item.username ?? "").lowercased()
            let noteLower = (item.noteText ?? item.loginNotes ?? "").lowercased()

            // Substring matches on name, username & noteText — always include, ranked highest
            let nameContains = nameLower.contains(query)
            let userContains = userLower.contains(query)
            let noteContains = noteLower.contains(query)
            // Site match only for domain-like queries ("sachs.com"): website/alias/equivalent/name tiers (see SiteMatcher.MatchKind)
            let siteScore = SiteMatcher.score(item, query: query, browserHost: isSiteSearch ? browserSite?.host : nil)

            if nameContains || userContains || noteContains || siteScore != nil {
                var score = 100
                if nameLower.hasPrefix(query) { score += 50 }
                else if nameContains { score += 25 }
                if let siteScore = siteScore { score += siteScore }
                if userContains { score += 10 }
                if noteContains { score += 5 }
                return (item, score)
            }

            // Fuzzy matching on name & username only (URLs contain too much noise)
            let nameScore = FuzzySearch.match(query: searchText, in: item.name)?.score ?? 0
            let userScore = FuzzySearch.match(query: searchText, in: item.username ?? "")?.score ?? 0
            let bestScore = max(nameScore, userScore)
            let minScore = max(searchText.count * 3, 5)
            guard bestScore >= minScore else { return nil }
            return (item, bestScore)
        }
        .sorted { a, b in
            if a.1 != b.1 { return a.1 > b.1 }
            if a.0.isFavorite != b.0.isFavorite { return a.0.isFavorite }
            return a.0.name.localizedCaseInsensitiveCompare(b.0.name) == .orderedAscending
        }
        .map(\.0)
    }

    var newPasswordStrength: Int {
        PasswordStrength.calculate(newPassword)
    }

    var setupPasswordStrength: Int {
        PasswordStrength.calculate(setupPassword)
    }

    var canSaveNewItem: Bool {
        guard !newName.isEmpty else { return false }
        switch newType {
        case .login: return !newUrl.isEmpty
        case .card: return !newCardNumber.isEmpty
        case .note: return !newNoteText.isEmpty
        }
    }

    // MARK: - Vault Health (cached, updated via Combine on $items)

    @Published var weakPasswordItemIDs: Set<UUID> = []
    @Published var reusedPasswordGroups: [[VaultItem]] = []
    @Published var reusedPasswordItemIDs: Set<UUID> = []
    @Published var duplicateLoginGroups: [[VaultItem]] = []
    @Published var duplicateLoginItemIDs: Set<UUID> = []
    @Published var flaggedItemIDs: Set<UUID> = []
    @Published var healthScore: Int = 100
    private var healthDebounce: AnyCancellable?

    // Breach detection (HIBP)
    @Published var compromisedItemIDs: Set<UUID> = []
    @Published var breachOccurrences: [UUID: Int] = [:]  // itemID -> breach count
    @Published var breachStatus: BreachStatus = .disabled
    @Published var breachCheckedAt: [UUID: Date] = [:]
    var breachTransport: HIBPService.Transport = HIBPService.send
    @Published var lastBreachCheckDate: Date? = nil
    private var breachCheckTask: Task<Void, Never>?

    func recomputeHealth() {
        let currentItems = activeItems

        let weak = Set<UUID>(
            currentItems.compactMap { item -> UUID? in
                guard item.type == .login, let pw = item.password, !pw.isEmpty else { return nil }
                return PasswordStrength.calculate(pw) < 50 ? item.id : nil
            }
        )

        let loginItems = currentItems.filter { $0.type == .login && $0.password != nil && !$0.password!.isEmpty }
        let pwGrouped = Dictionary(grouping: loginItems) { $0.password! }
        let reusedGroups = pwGrouped.values.filter { $0.count >= 2 }.sorted { $0.count > $1.count }
        let reusedIDs = Set<UUID>(reusedGroups.flatMap { $0.map(\.id) })

        let dupLoginItems = currentItems.filter {
            $0.type == .login && $0.url != nil && !$0.url!.isEmpty &&
            $0.username != nil && !$0.username!.isEmpty
        }
        let dupGrouped = Dictionary(grouping: dupLoginItems) { item in
            "\(item.url!.lowercased().trimmingCharacters(in: .whitespacesAndNewlines))|\(item.username!.lowercased().trimmingCharacters(in: .whitespacesAndNewlines))"
        }
        let dupGroups = dupGrouped.values.filter { $0.count >= 2 }.sorted { $0.count > $1.count }
        let dupIDs = Set<UUID>(dupGroups.flatMap { $0.map(\.id) })

        // Remove deleted or passwordless items from breach results
        let checkableIDs = Set(currentItems.filter { $0.type == .login && $0.password != nil && !$0.password!.isEmpty }.map(\.id))
        compromisedItemIDs = compromisedItemIDs.intersection(checkableIDs)
        breachOccurrences = breachOccurrences.filter { checkableIDs.contains($0.key) }

        let flagged = weak.union(reusedIDs).union(dupIDs).union(compromisedItemIDs)

        let logins = currentItems.filter { $0.type == .login && $0.password != nil && !$0.password!.isEmpty }
        let score: Int
        if logins.isEmpty {
            score = 100
        } else {
            // Compromised passwords get double penalty weight
            var penalty = 0.0
            for login in logins {
                if compromisedItemIDs.contains(login.id) {
                    penalty += 2.0  // severe: known breach
                } else if weak.contains(login.id) || reusedIDs.contains(login.id) {
                    penalty += 1.0
                } else if dupIDs.contains(login.id) {
                    penalty += 0.5
                }
            }
            let rawScore = max(0, Double(logins.count) - penalty) / Double(logins.count) * 100
            score = Int(round(rawScore))
        }

        weakPasswordItemIDs = weak
        reusedPasswordGroups = reusedGroups
        reusedPasswordItemIDs = reusedIDs
        duplicateLoginGroups = dupGroups
        duplicateLoginItemIDs = dupIDs
        flaggedItemIDs = flagged
        healthScore = score
    }

    func setupHealthMonitor() {
        healthDebounce?.cancel()
        healthDebounce = $items
            .debounce(for: .milliseconds(300), scheduler: RunLoop.main)
            .sink { [weak self] _ in
                self?.recomputeHealth()
            }
        recomputeHealth()
    }

    var mayShowAllClear: Bool {
        breachStatus.complete && flaggedItemIDs.isEmpty
    }

    func stopBreachCheck() {
        breachCheckTask?.cancel()
        breachCheckTask = nil
        breachStatus = .disabled
        lastBreachCheckDate = nil
        breachCheckedAt = [:]
        compromisedItemIDs = []
        breachOccurrences = [:]
        recomputeHealth()
    }

    private func invalidateBreachResults(previous: [VaultItem]) {
        guard isUnlocked, breachStatus != .disabled else { return }
        var before: [UUID: String] = [:]
        for item in previous where item.type == .login && item.deletedAt == nil && !(item.password ?? "").isEmpty {
            before[item.id] = item.password
        }
        let current = checkableLogins
        // HIBP hashes the exact UTF-8 bytes. Canonically equivalent strings
        // can have different encodings and must be checked separately.
        let unchanged = Set(current.compactMap { entry -> UUID? in
            guard let prior = before[entry.id], prior.utf8.elementsEqual(entry.password.utf8) else { return nil }
            return entry.id
        })
        guard unchanged.count != before.count || unchanged.count != current.count else { return }
        breachCheckTask?.cancel()
        breachStatus = current.isEmpty ? .empty : .pending
        lastBreachCheckDate = nil
        compromisedItemIDs.formIntersection(unchanged)
        breachOccurrences = breachOccurrences.filter { unchanged.contains($0.key) }
        breachCheckedAt = breachCheckedAt.filter { unchanged.contains($0.key) }
    }

    private var checkableLogins: [(id: UUID, password: String)] {
        activeItems.compactMap { item in
            guard item.type == .login, let password = item.password, !password.isEmpty else { return nil }
            return (item.id, password)
        }
    }

    func runBreachCheck() {
        guard isUnlocked, settingsViewModel?.breachCheckEnabled == true else {
            stopBreachCheck()
            return
        }
        breachCheckTask?.cancel()
        let logins = checkableLogins
        guard !logins.isEmpty else { breachStatus = .empty; return }
        let session = sessionID
        breachStatus = .checking
        breachCheckTask = Task { @MainActor [weak self, breachTransport] in
            let counts = await HIBPService.checkVault(items: logins, transport: breachTransport)
            guard let self, !Task.isCancelled, self.isUnlocked, self.sessionID == session,
                  self.settingsViewModel?.breachCheckEnabled == true else { return }
            let now = Date()
            for (id, count) in counts {
                self.breachCheckedAt[id] = now
                self.breachOccurrences[id] = count > 0 ? count : nil
            }
            self.compromisedItemIDs = Set(self.breachOccurrences.keys)
            if counts.count == logins.count {
                self.breachStatus = .complete(logins.count)
                self.lastBreachCheckDate = now
            } else if counts.isEmpty {
                self.breachStatus = .failed(logins.count)
            } else {
                self.breachStatus = .partial(checked: counts.count, total: logins.count)
            }
            self.recomputeHealth()
        }
    }

    func navigateToItem(_ id: UUID) {
        searchText = ""
        typeFilter = nil
        activeCategory = "all"
        showFavoritesOnly = false
        currentPanel = .list
        selectedItemID = id
    }

    func triggerLockError(_ message: String) {
        lockError = true
        lockErrorMessage = message
        shakeError = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
            self?.shakeError = false
        }
    }

    // MARK: - Session lifetime

    func lock() {
        let saved = saveChangesIfNeeded()
        endSession()
        if !saved {
            triggerLockError("Your latest edits could not be saved. Check free space and the vault location.")
        }
    }

    func endSession() {
        sessionID = UUID()
        authorizationID = nil
        quickUnlock.cancel()
        autoSaveDebounce?.cancel()
        settingsAutoSave?.cancel()
        recordsChanged = false
        savedSettings = nil
        healthDebounce?.cancel()
        toastWorkItem?.cancel()
        storage.lockVault()
        isUnlocked = false
        isLoading = false
        showBiometricPrompt = false
        isEnrollingTouchID = false
        showEnableBiometricPrompt = false
        currentScreen = storage.vaultFileExists ? .lock : .setup
        currentPanel = .list
        selectedItemID = nil
        selectedNoteID = nil
        searchText = ""
        clearBrowserContext()
        siteAliasOffer = nil
        siteAliasOffersAsked = []
        activeCategory = "all"
        typeFilter = nil
        items = []
        categories = []
        notes = []
        noteTags = []
        tasks = []
        newTaskText = ""
        deletedTasksForUndo = []
        noteSearchText = ""
        newTagName = ""
        newNoteTagName = ""
        activeNoteTag = "all"
        showNoteFavoritesOnly = false
        showExpandedNote = false
        showFindInNote = false
        openHeaderMenu = nil
        openTaskDateMenu = nil
        openTaskDatePicker = nil
        showTodoScopeDatePicker = false
        masterPasswordInput = ""
        setupPassword = ""
        setupConfirm = ""
        onboardingPasswordCreated = false
        isOnboarding = currentScreen == .setup
        needsSecretKeyRecovery = false
        secretKeyRecoveryInput = ""
        secretKeyRecoveryError = ""
        dismissSecretKeyDisplay()
        secretStorageDescription = "Unknown"
        needsKeyStorageRetry = false
        securityNotice = ""
        showPassword = false
        showCardNumber = false
        showCVV = false
        resetNewItem()
        isEditingItem = false
        cancelReauth()
        cancelImport()
        cancelExport()
        settingsViewModel?.showImportSuccess = false
        settingsViewModel?.showExportSuccess = false
        resetChangePassword()
        cancelReset()
        cancelStartFresh()
        toastMessage = nil
        toastCanUndo = false
        copiedField = nil
        clipboard.forceClearIfOwned()
        stopBreachCheck()
    }

    func snapshot() -> VaultData {
        VaultData(items: items, categories: categories, settings: settingsViewModel?.toVaultSettings() ?? .defaults,
                  notes: notes, noteTags: noteTags, tasks: tasks)
    }

    /// A read-only session must not overwrite the previous recovery copy.
    /// Track changes immediately so locking before the debounce still saves edits.
    func markSaved(_ settings: VaultSettings) {
        recordsChanged = false
        savedSettings = settings
    }

    @discardableResult
    private func saveChangesIfNeeded() -> Bool {
        guard isUnlocked, recordsChanged || settingsViewModel?.toVaultSettings() != savedSettings else {
            return true
        }
        return persistVault()
    }

    @discardableResult
    func persistVault() -> Bool {
        guard isUnlocked, storage.hasKey else { return true }
        do {
            let value = snapshot()
            try storage.saveVault(value)
            markSaved(value.settings)
            return true
        } catch {
            securityNotice = "Changes could not be saved. Check your disk and vault location."
            return false
        }
    }

    func setupAutoSave() {
        autoSaveDebounce?.cancel()

        autoSaveDebounce = Publishers.MergeMany(
            $items.dropFirst().map { _ in () }.eraseToAnyPublisher(),
            $categories.dropFirst().map { _ in () }.eraseToAnyPublisher(),
            $notes.dropFirst().map { _ in () }.eraseToAnyPublisher(),
            $noteTags.dropFirst().map { _ in () }.eraseToAnyPublisher(),
            $tasks.dropFirst().map { _ in () }.eraseToAnyPublisher()
        )
        .handleEvents(receiveOutput: { [weak self] _ in self?.recordsChanged = true })
        .debounce(for: .milliseconds(500), scheduler: RunLoop.main)
        .sink { [weak self] _ in
            self?.saveChangesIfNeeded()
        }

        settingsAutoSave?.cancel()
        settingsAutoSave = settingsViewModel?.objectWillChange
            .debounce(for: .milliseconds(500), scheduler: RunLoop.main)
            .sink { [weak self] _ in
                self?.saveChangesIfNeeded()
            }

        setupHealthMonitor()
        migrateSecureNotesToNotes()
        purgeExpiredTrash()
        runBreachCheck()
    }

    // MARK: - CRUD Actions

    func toggleFavorite(_ id: UUID) {
        if let index = items.firstIndex(where: { $0.id == id }) {
            items[index].isFavorite.toggle()
            items[index].modifiedAt = Date()
        }
    }

    func copyToClipboard(_ value: String, fieldName: String) {
        guard isUnlocked, !value.isEmpty else { return }
        let clearSeconds = settingsViewModel?.clipboardDelay
        clipboard.copy(value, clearAfter: clearSeconds)
        copiedField = fieldName

        // Snappy on-screen confirmation toast.
        let suffix = clearSeconds.map { " \u{00B7} clears in \($0)s" } ?? ""
        showToast("\(Self.toastLabel(for: fieldName)) copied\(suffix)")

        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            if self?.copiedField == fieldName {
                self?.copiedField = nil
            }
        }
    }

    /// Copies a login's password. If the login doesn't match the browser site (found by
    /// hand after clearing the pre-filled domain), offers to remember the site for it.
    func copyPassword(of item: VaultItem, fieldName: String) {
        guard let password = item.password, !password.isEmpty else { return }
        copyToClipboard(password, fieldName: fieldName)
        offerSiteAliasIfNeeded(for: item)
    }

    /// Shows a transient toast message, auto-dismissed after a short delay.
    /// Animation is applied at the view layer (see ContentView).
    func showToast(_ message: String, canUndo: Bool = false) {
        toastMessage = message
        toastCanUndo = canUndo
        if !canUndo { deletedTasksForUndo = [] }
        toastWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.toastMessage = nil
            self?.toastCanUndo = false
            self?.deletedTasksForUndo = []
        }
        toastWorkItem = work
        // Longer when there's an Undo button to reach
        DispatchQueue.main.asyncAfter(deadline: .now() + (canUndo ? 5.0 : 2.0), execute: work)
    }

    /// Maps an internal copy field name to a human-readable label for toasts.
    private static func toastLabel(for fieldName: String) -> String {
        if fieldName == "generated" { return "Password" }
        if fieldName.hasPrefix("qa-user") || fieldName == "user" { return "Username" }
        if fieldName.hasPrefix("qa-pass") || fieldName == "pass" || fieldName.hasPrefix("hist-") { return "Password" }
        if fieldName.hasPrefix("qa-card") || fieldName == "cardnum" { return "Card number" }
        if fieldName == "url" { return "Website" }
        if fieldName == "cvv" { return "CVV" }
        if fieldName == "exp" { return "Expiry" }
        if fieldName == "holder" { return "Cardholder" }
        if fieldName == "note" { return "Note" }
        if fieldName == "totp" { return "One-time code" }
        if fieldName == "secretKey" { return "Secret key" }
        return "Value"
    }

    // MARK: - Learned Sites

    private func offerSiteAliasIfNeeded(for item: VaultItem) {
        guard item.type == .login, let site = browserSite,
              !SiteMatcher.matches(item, site: site) else { return }
        let key = "\(item.id)|\(site.domain)"
        guard !siteAliasOffersAsked.contains(key) else { return }
        siteAliasOffersAsked.insert(key)
        siteAliasOffer = SiteAliasOffer(itemID: item.id, itemName: item.name, domain: site.domain)
    }

    func acceptSiteAliasOffer() {
        guard let offer = siteAliasOffer else { return }
        siteAliasOffer = nil
        if addSiteAlias(offer.domain, to: offer.itemID) {
            showToast("Saved \(offer.domain) to \(offer.itemName)")
        }
    }

    func dismissSiteAliasOffer() {
        siteAliasOffer = nil
    }

    /// Adds a learned domain to a login. Leaves `modifiedAt` alone — it drives
    /// password-age warnings and the "Modified" sort.
    @discardableResult
    func addSiteAlias(_ domain: String, to id: UUID) -> Bool {
        let domain = domain.lowercased()
        guard let index = items.firstIndex(where: { $0.id == id }) else { return false }
        var aliases = items[index].siteAliases ?? []
        guard !aliases.contains(where: { $0.lowercased() == domain }) else { return false }
        aliases.append(domain)
        items[index].siteAliases = aliases
        return true
    }

    func removeSiteAlias(_ domain: String, from id: UUID) {
        guard let index = items.firstIndex(where: { $0.id == id }) else { return }
        let remaining = (items[index].siteAliases ?? []).filter { $0.lowercased() != domain.lowercased() }
        items[index].siteAliases = remaining.isEmpty ? nil : remaining
        showToast("Removed \(domain)")
    }

    // MARK: - Add New Item

    func saveNewItem() {
        guard isUnlocked, !newSaved, canSaveNewItem else { return }

        let item: VaultItem
        switch newType {
        case .login:
            let totp = TOTPService.extractSecret(from: newTotpSecret)
            let notes = newLoginNotes.isEmpty ? nil : newLoginNotes
            item = .newLogin(name: newName, url: newUrl, username: newUsername, password: newPassword, category: newCategory, totpSecret: totp, loginNotes: notes)
        case .card:
            item = .newCard(name: newName, cardType: newCardType, cardHolder: newCardHolder, cardNumber: newCardNumber, expiry: newExpiry, cvv: newCvv, cardNotes: newCardNotes, category: newCategory)
        case .note:
            item = .newNote(name: newName, noteText: newNoteText, category: newCategory)
        }

        items.insert(item, at: 0)
        newSaved = true

        let session = sessionID
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            guard let self, self.isUnlocked, self.sessionID == session, self.newSaved else { return }
            if self.currentPanel == .addNew { self.currentPanel = .list }
            self.resetNewItem()
        }
    }

    func resetNewItem() {
        newType = .login
        newName = ""
        newUrl = ""
        newUsername = ""
        newPassword = ""
        newCategory = "personal"
        showNewPassword = false
        newSaved = false
        newCardType = ""
        newCardHolder = ""
        newCardNumber = ""
        newExpiry = ""
        newCvv = ""
        newCardNotes = ""
        newNoteText = ""
        newTotpSecret = ""
        newLoginNotes = ""
    }

    /// Opens the add form as a login pre-filled for the browser site ("Add login for sachs.com").
    func addLoginForBrowserSite() {
        guard let site = browserSite else { return }
        let category = activeCategory
        navigateToPanel(.addNew)  // resets the form, so pre-fill after
        newType = .login
        newUrl = site.origin
        newName = Self.suggestedLoginName(for: site)
        if categoryFor(key: category) != nil { newCategory = category }
    }

    /// Labels that never name a site ("login.sachs.com" is "Sachs", not "Login").
    private static let genericHostLabels: Set<String> = [
        "www", "login", "signin", "auth", "account", "accounts", "secure", "my", "app",
        "portal", "sso", "id", "online", "web", "m",
    ]

    /// "goldmansachs.com" → "Goldmansachs"; "acme.atlassian.net" → "Acme (Atlassian)".
    static func suggestedLoginName(for site: BrowserSite) -> String {
        let host = site.host.lowercased()
        func titled(_ label: String) -> String {
            label.split(separator: "-").map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined(separator: " ")
        }

        // IP addresses and single-label hosts (localhost) have no name to derive
        if host.allSatisfy({ $0.isNumber || $0 == "." || $0 == ":" }) || !host.contains(".") {
            return host
        }

        // Multi-tenant platforms ("acme.atlassian.net"); the list is sorted longest suffix first
        if let platform = SiteMatcher.multiTenantSuffixes.first(where: { host.hasSuffix(".\($0)") }) {
            let tenantLabels = host.dropLast(platform.count + 1).split(separator: ".").map(String.init)
            if let tenant = tenantLabels.last(where: { !genericHostLabels.contains($0) }) {
                let platformLabel = platform.split(separator: ".").map(String.init)
                    .first(where: { !genericHostLabels.contains($0) }) ?? platform
                return "\(titled(tenant)) (\(titled(platformLabel)))"
            }
        }

        let main = site.domain.lowercased().split(separator: ".").first.map(String.init) ?? host
        return titled(main)
    }

    // MARK: - To-Do (standalone To-Do mini-app)

    /// Adds a new task to the top of the list (quick-add prepends). Dates, "!" and
    /// "every …" in the text become the due date, flag and repeat (see `TaskQuickAdd`).
    func addTask(_ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let parsed = TaskQuickAdd.parse(trimmed)
        tasks.insert(TodoTask(
            text: parsed.title, pri: parsed.flagged, due: parsed.due, repeatRule: parsed.repeatRule,
            monthlyAnchorDay: parsed.repeatRule == .monthly ? parsed.due.map { Calendar.current.component(.day, from: $0) } : nil
        ), at: 0)
        newTaskText = ""
    }

    /// Toggle completion. Repeating tasks advance to the next occurrence and stay
    /// active (never marked done); one-off tasks flip done/active.
    func toggleTask(_ id: UUID) {
        guard let idx = tasks.firstIndex(where: { $0.id == id }) else { return }
        if tasks[idx].repeatRule != .never && !tasks[idx].done {
            // Remember the day-of-month before advancing, so "monthly on the 31st" survives February
            if tasks[idx].repeatRule == .monthly && tasks[idx].monthlyAnchorDay == nil {
                tasks[idx].monthlyAnchorDay = Calendar.current.component(.day, from: tasks[idx].due ?? Date())
            }
            if let next = tasks[idx].nextOccurrence() {
                tasks[idx].due = next
                // Not "done" (it stays active), but remembered so progress counts it for today
                tasks[idx].completedAt = Date()
                showToast("Repeats \u{00B7} next \(tasks[idx].dueLabel() ?? "")")
            }
            return
        }
        tasks[idx].done.toggle()
        tasks[idx].completedAt = tasks[idx].done ? Date() : nil
    }

    /// Deletes a task; the toast offers Undo for a few seconds.
    func deleteTask(_ id: UUID) {
        guard let idx = tasks.firstIndex(where: { $0.id == id }) else { return }
        let task = tasks.remove(at: idx)
        deletedTasksForUndo = [(idx, task)]
        showToast("Task deleted", canUndo: true)
    }

    /// Removes all completed (non-repeating) tasks; the toast offers Undo.
    func clearCompletedTasks() {
        let removed = tasks.enumerated().filter { $0.element.done }.map { (index: $0.offset, task: $0.element) }
        guard !removed.isEmpty else { return }
        tasks.removeAll { $0.done }
        deletedTasksForUndo = removed
        showToast("Cleared \(removed.count) completed task\(removed.count == 1 ? "" : "s")", canUndo: true)
    }

    /// Puts back the tasks removed by the last delete / Clear completed, at their old positions.
    func undoTaskDeletion() {
        let restore = deletedTasksForUndo.sorted { $0.index < $1.index }
        guard !restore.isEmpty else { return }
        for entry in restore where !tasks.contains(where: { $0.id == entry.task.id }) {
            tasks.insert(entry.task, at: min(entry.index, tasks.count))
        }
        toastWorkItem?.cancel()
        toastMessage = nil
        toastCanUndo = false
        deletedTasksForUndo = []
    }

    /// Whether any completed task is currently visible under the active filters.
    var hasVisibleCompleted: Bool {
        filteredTasks.contains { $0.done }
    }

    func toggleTaskFlag(_ id: UUID) {
        guard let idx = tasks.firstIndex(where: { $0.id == id }) else { return }
        tasks[idx].pri.toggle()
    }

    func setTaskDue(_ id: UUID, _ date: Date?) {
        guard let idx = tasks.firstIndex(where: { $0.id == id }) else { return }
        tasks[idx].due = date.map { Calendar.current.startOfDay(for: $0) }
        // A date picked by hand sets the day a monthly repeat sticks to
        tasks[idx].monthlyAnchorDay = date.map { Calendar.current.component(.day, from: $0) }
    }

    func setTaskRepeat(_ id: UUID, _ rule: TaskRepeat) {
        guard let idx = tasks.firstIndex(where: { $0.id == id }) else { return }
        tasks[idx].repeatRule = rule
        tasks[idx].monthlyAnchorDay = tasks[idx].due.map { Calendar.current.component(.day, from: $0) }
    }

    func editTaskText(_ id: UUID, _ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let idx = tasks.firstIndex(where: { $0.id == id }), !trimmed.isEmpty else { return }
        tasks[idx].text = trimmed
    }

    /// Preset due dates used by the date menus.
    static func presetDate(_ scope: TaskDateScope, now: Date = Date(), calendar: Calendar = .current) -> Date? {
        let today = calendar.startOfDay(for: now)
        switch scope {
        case .today: return today
        case .tomorrow: return calendar.date(byAdding: .day, value: 1, to: today)
        case .thisWeekend: return TaskDates.thisWeekendDate(now: now, calendar: calendar)
        case .nextWeek: return TaskDates.nextWeekStart(now: now, calendar: calendar)
        default: return nil
        }
    }

    /// Saturday and Sunday of "this weekend" (see `TaskDates.thisWeekend`).
    static func thisWeekend(now: Date = Date(), calendar: Calendar = .current) -> (saturday: Date, sunday: Date) {
        TaskDates.thisWeekend(now: now, calendar: calendar)
    }

    // MARK: To-Do filtering / grouping

    /// Tasks after status + flag + date-scope filters (manual order preserved).
    var filteredTasks: [TodoTask] {
        tasks.filter { task in
            switch todoStatus {
            case .all: break
            case .active: if task.done { return false }
            case .done: if !task.done { return false }
            }
            if todoFlagOnly && !task.pri { return false }
            return taskMatchesScope(task)
        }
    }

    private func taskMatchesScope(_ task: TodoTask) -> Bool {
        let cal = Calendar.current
        switch todoScope {
        case .anytime: return true
        case .noDate: return task.due == nil
        case .overdue: return task.isOverdue()
        case .today: return task.due.map { cal.isDateInToday($0) } ?? false
        case .tomorrow: return task.due.map { cal.isDateInTomorrow($0) } ?? false
        case .thisWeekend:
            guard let due = task.due else { return false }
            let weekend = Self.thisWeekend()
            let d = cal.startOfDay(for: due)
            return d == weekend.saturday || d == weekend.sunday
        case .nextWeek:
            guard let due = task.due, let mon = Self.presetDate(.nextWeek),
                  let end = cal.date(byAdding: .day, value: 6, to: mon) else { return false }
            let d = cal.startOfDay(for: due)
            return d >= cal.startOfDay(for: mon) && d <= cal.startOfDay(for: end)
        case .pick(let date):
            return task.due.map { cal.isDate($0, inSameDayAs: date) } ?? false
        }
    }

    /// Agenda mode (grouped under date headers): scope = Anytime and status ≠ Done.
    var todoIsAgenda: Bool {
        if case .anytime = todoScope, todoStatus != .done { return true }
        return false
    }

    /// Agenda groups in display order, non-empty only.
    var todoAgenda: [(bucket: TaskBucket, tasks: [TodoTask])] {
        var groups: [TaskBucket: [TodoTask]] = [:]
        for task in filteredTasks {
            let b: TaskBucket = task.done ? .completed : task.bucket()
            groups[b, default: []].append(task)
        }
        return TaskBucket.allCases.compactMap { bucket in
            guard let ts = groups[bucket], !ts.isEmpty else { return nil }
            if bucket == .completed && todoStatus != .all { return nil }
            return (bucket, bucket == .completed ? Self.byCompletion(ts) : TodoTask.agendaOrder(ts))
        }
    }

    /// Progress for the header bar. One-off tasks count as before. A repeating task never
    /// becomes "done", so it counts only for today: done once ticked today, open while it's
    /// due today or overdue — otherwise repeats would keep the bar from ever reaching 100%.
    var todoProgress: (done: Int, total: Int) {
        let cal = Calendar.current
        let startToday = cal.startOfDay(for: Date())
        var done = 0, total = 0
        for task in tasks where !todoFlagOnly || task.pri {
            if task.repeatRule == .never {
                guard taskMatchesScope(task) else { continue }
                total += 1
                if task.done { done += 1 }
                continue
            }
            let tickedToday = task.completedAt.map { cal.isDateInToday($0) } ?? false
            let dueNow = task.due.map { cal.startOfDay(for: $0) <= startToday } ?? false
            // A repeat ticked today has already moved to its next date; keep it in Today's progress
            let inScope = taskMatchesScope(task) || (tickedToday && todoScope == .today)
            guard inScope else { continue }
            if tickedToday { total += 1; done += 1 }
            else if dueNow { total += 1 }
        }
        return (done, total)
    }

    /// Open tasks due today or overdue — the badge on To-Do and (optionally) the menu bar.
    var dueTaskCount: Int {
        let startToday = Calendar.current.startOfDay(for: Date())
        return tasks.filter { task in
            guard !task.done, let due = task.due else { return false }
            return Calendar.current.startOfDay(for: due) <= startToday
        }.count
    }

    /// Tasks for display: open ones by date (flagged first per day), then completed ones
    /// most recently finished first.
    var displayedTasks: [TodoTask] {
        let filtered = filteredTasks
        return TodoTask.agendaOrder(filtered.filter { !$0.done }) + Self.byCompletion(filtered.filter { $0.done })
    }

    private static func byCompletion(_ tasks: [TodoTask]) -> [TodoTask] {
        tasks.sorted { ($0.completedAt ?? .distantPast) > ($1.completedAt ?? .distantPast) }
    }

    /// Tasks matching the main vault search, shown below items and notes: open first
    /// (soonest due), then completed. Hidden while a category/type/favorites filter is on.
    var vaultSearchTasks: [TodoTask] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty, activeCategory == "all", typeFilter == nil, !showFavoritesOnly else { return [] }
        let matches = tasks.filter { $0.text.lowercased().contains(query) }
        let open = matches.filter { !$0.done }
            .sorted { ($0.due ?? .distantFuture) < ($1.due ?? .distantFuture) }
        return open + Self.byCompletion(matches.filter { $0.done })
    }

    /// Opens To-Do with filters reset so a task picked from the vault search is visible.
    func openTodoFromVaultSearch() {
        todoStatus = .all
        todoScope = .anytime
        todoFlagOnly = false
        navigateToPanel(.todo)
    }

    /// A prompt or sheet is covering the window; Esc belongs to it (e.g. its Cancel button).
    var isModalOverlayShown: Bool {
        showReauthPrompt || showImportPreview || showExportSheet || showResetConfirmation
            || showStartFreshConfirmation || showSecretKey || showEnableBiometricPrompt || isOnboarding
    }

    /// The add-item form has input that Esc/Back would throw away.
    var hasUnsavedNewItem: Bool {
        currentPanel == .addNew && ![
            newName, newUrl, newUsername, newPassword, newCardHolder, newCardNumber,
            newExpiry, newCvv, newCardNotes, newNoteText, newLoginNotes,
        ].allSatisfy { $0.isEmpty }
    }

    /// Context-aware "Back" used by the Back button and the Left-arrow shortcut.
    /// Returns true if it navigated (so the key press can be consumed), false if
    /// there was nowhere to go back to (e.g. already on the list).
    @discardableResult
    func goBack() -> Bool {
        // 1. Item detail / edit overlay (mirrors ItemDetailView's dismiss).
        if selectedItemID != nil {
            selectedItemID = nil
            showPassword = false
            showCardNumber = false
            showCVV = false
            isEditingItem = false
            return true
        }
        // 2. Open note editor (mirrors NoteEditorView's leaveEditor).
        if let id = selectedNoteID {
            selectedNoteID = nil
            discardNoteIfEmpty(id)
            return true
        }
        // 3. Note tags sub-panel → back to Notes.
        if currentPanel == .noteTags {
            navigateToPanel(.notes)
            return true
        }
        // 4. Any other sub-panel → back to the list.
        if currentPanel != .list {
            navigateToPanel(.list)
            return true
        }
        return false
    }

    func navigateToPanel(_ panel: VaultPanel) {
        let leavingHealth = currentPanel == .health
        currentPanel = panel
        if panel != .list || leavingHealth {
            selectedItemID = nil
        }
        if panel == .addNew {
            resetNewItem()
            newType = typeFilter ?? .login
        }
        if panel != .notes {
            selectedNoteID = nil
        }
    }

    // MARK: - Notes (standalone Notes mini-app)

    /// Notes after applying the active tag + favorites filters, sorted with
    /// starred notes pinned to the top, then by `noteSortOption`.
    /// Notes not in the Trash.
    var activeNotes: [Note] {
        notes.filter { $0.deletedAt == nil }
    }

    private var sortedVisibleNotes: [Note] {
        activeNotes
            .filter { note in
                let matchesTag = activeNoteTag == "all" || note.tag == activeNoteTag
                let matchesFavorite = !showNoteFavoritesOnly || note.isFavorite
                return matchesTag && matchesFavorite
            }
            .sorted { a, b in
                if a.isFavorite != b.isFavorite { return a.isFavorite }
                switch noteSortOption {
                case .nameAsc:
                    return a.displayTitle.localizedCaseInsensitiveCompare(b.displayTitle) == .orderedAscending
                case .nameDesc:
                    return a.displayTitle.localizedCaseInsensitiveCompare(b.displayTitle) == .orderedDescending
                case .newestFirst:
                    return a.createdAt > b.createdAt
                case .oldestFirst:
                    return a.createdAt < b.createdAt
                case .recentlyModified:
                    return a.modifiedAt > b.modifiedAt
                }
            }
    }

    /// Notes filtered by the in-app search bar, tag, and favorites.
    var filteredNotes: [Note] {
        let sorted = sortedVisibleNotes
        let query = noteSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return sorted }
        return sorted.filter { $0.body.lowercased().contains(query) }
    }

    /// Rows for the Notes list. When a search is active, each row carries a
    /// snippet of text around the first match (with the matched substring
    /// isolated for highlighting); otherwise it carries the usual preview line.
    var noteEntries: [NoteListEntry] {
        let sorted = sortedVisibleNotes
        let query = noteSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            return sorted.map { NoteListEntry(note: $0, prefix: $0.previewSubtitle, match: "", suffix: "") }
        }
        return sorted.compactMap { Self.noteSearchEntry($0, query: query) }
    }

    /// A list row for `note` with a snippet around the first match of `query`, or nil if it doesn't match.
    static func noteSearchEntry(_ note: Note, query: String) -> NoteListEntry? {
        let body = note.body
        guard let range = body.lowercased().range(of: query.lowercased()) else { return nil }

        let contextChars = 30
        let beforeCount = body.distance(from: body.startIndex, to: range.lowerBound)
        let afterCount = body.distance(from: range.upperBound, to: body.endIndex)
        let lower = body.index(range.lowerBound, offsetBy: -min(contextChars, beforeCount))
        let upper = body.index(range.upperBound, offsetBy: min(contextChars, afterCount))

        var prefix = String(body[lower..<range.lowerBound]).replacingOccurrences(of: "\n", with: " ")
        let match = String(body[range])
        var suffix = String(body[range.upperBound..<upper]).replacingOccurrences(of: "\n", with: " ")
        if lower != body.startIndex { prefix = "\u{2026}" + prefix }
        if upper != body.endIndex { suffix += "\u{2026}" }

        return NoteListEntry(note: note, prefix: prefix, match: match, suffix: suffix)
    }

    /// Notes matching the main vault search, shown below the item results. Hidden while a
    /// category or type filter is active (notes have neither); respects the favorites filter.
    var vaultSearchNoteEntries: [NoteListEntry] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty, activeCategory == "all", typeFilter == nil else { return [] }
        return activeNotes
            .filter { !showFavoritesOnly || $0.isFavorite }
            .sorted { a, b in
                if a.isFavorite != b.isFavorite { return a.isFavorite }
                return a.modifiedAt > b.modifiedAt
            }
            .compactMap { Self.noteSearchEntry($0, query: query) }
    }

    /// Opens a note from the main vault search results.
    func openNoteFromVaultSearch(_ id: UUID) {
        navigateToPanel(.notes)
        selectedNoteID = id
    }

    /// Opens Notes filtered by the current vault search ("Show all in Notes").
    func showVaultSearchInNotes() {
        let query = searchText
        activeNoteTag = "all"
        showNoteFavoritesOnly = showFavoritesOnly
        navigateToPanel(.notes)
        noteSearchText = query
    }

    var selectedNote: Note? {
        guard let id = selectedNoteID else { return nil }
        return notes.first { $0.id == id }
    }

    /// Creates a blank note, selects it, and returns its id so the editor can focus it.
    /// Inherits the currently-filtered tag (if any) so new notes land where you're looking.
    @discardableResult
    func addNote() -> UUID {
        let inheritedTag = activeNoteTag == "all" ? nil : activeNoteTag
        let note = Note(tag: inheritedTag)
        notes.insert(note, at: 0)
        selectedNoteID = note.id
        return note.id
    }

    func toggleNoteFavorite(_ id: UUID) {
        guard let idx = notes.firstIndex(where: { $0.id == id }) else { return }
        notes[idx].isFavorite.toggle()
        notes[idx].modifiedAt = Date()
    }

    /// Assigns (or clears, with nil) a note's tag.
    func setNoteTag(_ id: UUID, tag: String?) {
        guard let idx = notes.firstIndex(where: { $0.id == id }) else { return }
        notes[idx].tag = tag
        notes[idx].modifiedAt = Date()
    }

    func noteTagFor(key: String) -> VaultCategory? {
        noteTags.first { $0.key == key }
    }

    /// Adds a new note tag from `newNoteTagName`/`newNoteTagColor`, then resets the inputs.
    func addNoteTag() {
        let trimmed = newNoteTagName.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        let key = trimmed.lowercased().replacingOccurrences(of: " ", with: "_")
        guard !noteTags.contains(where: { $0.key == key }) else { return }
        noteTags.append(VaultCategory(key: key, label: trimmed, color: newNoteTagColor))
        newNoteTagName = ""
        newNoteTagColor = VaultCategory.availableColors[0]
    }

    /// Removes a note tag and clears it from any notes that used it.
    func removeNoteTag(_ key: String) {
        noteTags.removeAll { $0.key == key }
        for idx in notes.indices where notes[idx].tag == key {
            notes[idx].tag = nil
        }
        if activeNoteTag == key { activeNoteTag = "all" }
    }

    func updateNoteTag(key: String, newLabel: String, newColor: String) {
        guard let idx = noteTags.firstIndex(where: { $0.key == key }) else { return }
        noteTags[idx].label = newLabel
        noteTags[idx].color = newColor
    }

    func noteTagHasNotes(_ key: String) -> Bool {
        notes.contains { $0.tag == key }
    }

    /// Updates a note's body and bumps its modified date. Triggers autosave.
    func updateNoteBody(_ id: UUID, body: String) {
        guard let idx = notes.firstIndex(where: { $0.id == id }) else { return }
        guard notes[idx].body != body else { return }
        notes[idx].body = body
        notes[idx].modifiedAt = Date()
    }

    /// Updates a note's rich-text content (RTF + plaintext mirror) and bumps its
    /// modified date. Called by the rich-text editor on every change. No-ops when
    /// nothing actually changed so re-renders don't spuriously bump timestamps.
    func updateNoteContent(_ id: UUID, rtfData: Data, plainText: String) {
        guard let idx = notes.firstIndex(where: { $0.id == id }) else { return }
        guard notes[idx].body != plainText || notes[idx].rtfData != rtfData else { return }
        notes[idx].body = plainText
        notes[idx].rtfData = rtfData
        notes[idx].modifiedAt = Date()
    }

    /// Moves a note to the Trash (restorable for 30 days).
    func deleteNote(_ id: UUID) {
        if let idx = notes.firstIndex(where: { $0.id == id }) {
            notes[idx].deletedAt = Date()
        }
        if selectedNoteID == id { selectedNoteID = nil }
    }

    func restoreNote(_ id: UUID) {
        if let idx = notes.firstIndex(where: { $0.id == id }) {
            notes[idx].deletedAt = nil
        }
    }

    func permanentlyDeleteNote(_ id: UUID) {
        notes.removeAll { $0.id == id }
        if selectedNoteID == id { selectedNoteID = nil }
    }

    /// Discards a note if the user opened a fresh blank one and never typed anything
    /// (permanently — an empty note isn't worth a Trash entry).
    func discardNoteIfEmpty(_ id: UUID) {
        guard let note = notes.first(where: { $0.id == id }), note.isEffectivelyEmpty else { return }
        permanentlyDeleteNote(id)
    }

    /// Moves legacy secure notes (`VaultItem` type `.note`) into the Notes app, once.
    /// Name becomes the first line, category becomes a note tag (created if needed),
    /// favorite/dates/trash state carry over. Skips notes whose text already exists in
    /// Notes (e.g. re-importing a backup). Runs after unlock and after imports.
    func migrateSecureNotesToNotes() {
        let secureNotes = items.filter { $0.type == .note }
        guard !secureNotes.isEmpty else { return }

        let existingBodies = Set(notes.map { $0.body.trimmingCharacters(in: .whitespacesAndNewlines) })
        var migrated: [Note] = []
        for item in secureNotes {
            let title = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let text = (item.noteText ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let body: String
            if title.isEmpty || text.hasPrefix(title) { body = text.isEmpty ? title : text }
            else if text.isEmpty { body = title }
            else { body = title + "\n" + text }

            guard !body.isEmpty, !existingBodies.contains(body) else { continue }
            migrated.append(Note(
                id: item.id, body: body, isFavorite: item.isFavorite,
                tag: noteTagKey(forItemCategory: item.category),
                createdAt: item.createdAt, modifiedAt: item.modifiedAt, deletedAt: item.deletedAt
            ))
        }

        notes.insert(contentsOf: migrated.sorted { $0.modifiedAt > $1.modifiedAt }, at: 0)
        items.removeAll { $0.type == .note }
        persistVault()

        let moved = migrated.filter { $0.deletedAt == nil }.count
        if moved > 0 {
            showToast("Moved \(moved) secure note\(moved == 1 ? "" : "s") to Notes")
        }
        logger.info("Migrated \(migrated.count, privacy: .public) secure notes to Notes")
    }

    /// Note tag matching a vault category (same key), copying the category into the
    /// note tags if needed. nil if the category no longer exists, or for the default
    /// "personal" category (every new/imported item gets it, so it would tag everything).
    private func noteTagKey(forItemCategory key: String) -> String? {
        guard key != "personal" else { return nil }
        if noteTags.contains(where: { $0.key == key }) { return key }
        guard let category = categoryFor(key: key) else { return nil }
        noteTags.append(VaultCategory(key: category.key, label: category.label, color: category.color))
        return key
    }

    // MARK: - Category Management

    func addCategory() {
        let trimmed = newTagName.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        let key = trimmed.lowercased().replacingOccurrences(of: " ", with: "_")
        guard !categories.contains(where: { $0.key == key }) else { return }

        let category = VaultCategory(key: key, label: trimmed, color: newTagColor)
        categories.append(category)
        newTagName = ""
        newTagColor = VaultCategory.availableColors[0]
    }

    func removeCategory(_ key: String) {
        guard !categoryHasItems(key) else { return }
        categories.removeAll { $0.key == key }
        if activeCategory == key {
            activeCategory = "all"
        }
    }

    func updateCategory(key: String, newLabel: String, newColor: String) {
        guard let idx = categories.firstIndex(where: { $0.key == key }) else { return }
        categories[idx].label = newLabel
        categories[idx].color = newColor
    }

    func categoryHasItems(_ key: String) -> Bool {
        activeItems.contains { $0.category == key }
    }

    func categoryFor(key: String) -> VaultCategory? {
        categories.first { $0.key == key }
    }

    func deleteItem(_ id: UUID) {
        if let idx = items.firstIndex(where: { $0.id == id }) {
            items[idx].deletedAt = Date()
        }
        if selectedItemID == id {
            selectedItemID = nil
        }
    }

    func restoreItem(_ id: UUID) {
        if let idx = items.firstIndex(where: { $0.id == id }) {
            items[idx].deletedAt = nil
        }
    }

    func permanentlyDeleteItem(_ id: UUID) {
        items.removeAll { $0.id == id }
    }

    func emptyTrash() {
        items.removeAll { $0.deletedAt != nil }
        notes.removeAll { $0.deletedAt != nil }
    }

    func purgeExpiredTrash() {
        let cutoff = Date().addingTimeInterval(-30 * 24 * 60 * 60)
        let expired: (Date?) -> Bool = { $0.map { $0 < cutoff } ?? false }
        if items.contains(where: { expired($0.deletedAt) }) {
            items.removeAll { expired($0.deletedAt) }
        }
        if notes.contains(where: { expired($0.deletedAt) }) {
            notes.removeAll { expired($0.deletedAt) }
        }
    }

    // MARK: - Edit Item

    private func clearEditDraft() {
        editingItemID = nil
        editName = ""
        editUrl = ""
        editUsername = ""
        editCategory = ""
        editCardType = ""
        editCardHolder = ""
        editExpiry = ""
        editPassword = ""
        editCardNumber = ""
        editCvv = ""
        editCardNotes = ""
        editNoteText = ""
        editTotpSecret = ""
        editLoginNotes = ""
        showEditPassword = false
    }

    func startEditing(_ item: VaultItem) {
        guard isUnlocked, item.id == selectedItemID else { return }
        editingItemID = item.id
        editName = item.name
        editUrl = item.url ?? ""
        editUsername = item.username ?? ""
        editPassword = item.password ?? ""
        editCategory = item.category
        editCardType = item.cardType ?? ""
        editCardHolder = item.cardHolder ?? ""
        editCardNumber = item.cardNumber ?? ""
        editExpiry = item.expiry ?? ""
        editCvv = item.cvv ?? ""
        editCardNotes = item.cardNotes ?? ""
        editNoteText = item.noteText ?? ""
        editTotpSecret = item.totpSecret ?? ""
        editLoginNotes = item.loginNotes ?? ""
        showEditPassword = false
        isEditingItem = true
    }

    func saveEditedItem() {
        guard isUnlocked, isEditingItem, let id = selectedItemID, editingItemID == id,
              let idx = items.firstIndex(where: { $0.id == id }) else { return }

        items[idx].name = editName
        items[idx].category = editCategory
        items[idx].modifiedAt = Date()

        switch items[idx].type {
        case .login:
            // Track password history if password changed
            if let oldPassword = items[idx].password,
               !oldPassword.isEmpty,
               !editPassword.utf8.elementsEqual(oldPassword.utf8) {
                let entry = PasswordHistoryEntry(password: oldPassword)
                var history = items[idx].previousPasswords ?? []
                history.insert(entry, at: 0)
                if history.count > 20 { history = Array(history.prefix(20)) }
                items[idx].previousPasswords = history
            }
            items[idx].url = editUrl
            items[idx].username = editUsername.isEmpty ? nil : editUsername
            items[idx].password = editPassword.isEmpty ? nil : editPassword
            items[idx].totpSecret = TOTPService.extractSecret(from: editTotpSecret)
            items[idx].loginNotes = editLoginNotes.isEmpty ? nil : editLoginNotes
        case .card:
            items[idx].cardType = editCardType.isEmpty ? nil : editCardType
            items[idx].cardHolder = editCardHolder
            items[idx].cardNumber = editCardNumber
            items[idx].expiry = editExpiry
            items[idx].cvv = editCvv
            items[idx].cardNotes = editCardNotes.isEmpty ? nil : editCardNotes
        case .note:
            items[idx].noteText = editNoteText
        }

        isEditingItem = false
    }

    func cancelEditing() {
        isEditingItem = false
    }

    // MARK: - Card Input Formatting

    static func formatCardNumber(_ input: String) -> String {
        let digits = input.filter(\.isNumber)
        let capped = String(digits.prefix(16))
        var result = ""
        for (i, ch) in capped.enumerated() {
            if i > 0 && i % 4 == 0 { result += " " }
            result.append(ch)
        }
        return result
    }

    static func formatExpiry(_ input: String) -> String {
        let digits = input.filter(\.isNumber)
        let capped = String(digits.prefix(4))
        if capped.count > 2 {
            return String(capped.prefix(2)) + "/" + String(capped.dropFirst(2))
        }
        return capped
    }

    static func formatCVV(_ input: String) -> String {
        String(input.filter(\.isNumber).prefix(3))
    }
}
