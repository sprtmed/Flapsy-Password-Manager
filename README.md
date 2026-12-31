# Flapsy Password Manager

**A no-nonsense password manager for Mac.**

Flapsy stores logins, cards, notes and tasks in a local encrypted vault. Open it from the menu bar or press `Cmd+Shift+P`. It doesn't require a cloud account.

## 📥 Download and upgrade

Download a published build from [GitHub Releases](https://github.com/sprtmed/Flapsy-Password-Manager/releases/latest). Quit Flapsy, open the DMG and drag Flapsy to Applications. This README describes the **2.7.1 source**. Check the release notes for the version you downloaded.

**Before upgrading from 2.6.x**, confirm that you can unlock with your master password, save the original Emergency Kit outside Flapsy and keep an independent backup. Old Touch ID shortcuts will no longer unlock the vault. Sign in with the master password once, then set up Touch ID again in Settings if you want it. The upgrade keeps existing passwords and the v2 vault format.

**If Touch ID setup failed in 2.7.0**, unlock with your master password and retry **Settings → Security & Privacy → Touch ID** in 2.7.1. Flapsy checks the local Keychain for an older shortcut without reading its contents. It skips missing records and verifies removal of an existing shortcut before enrolling a new one. If macOS still blocks cleanup, use your master password and report the displayed error code privately. Do not delete Keychain items or reset the vault to fix this.

## 🚀 Getting started

1. Open Flapsy and choose a unique master password. New master and encrypted backup passwords require at least 15 characters. Consider six independently random words. Spaces at either end count and must match.
2. Save your Emergency Kit separately from the vault file. To reopen a v2 vault on another Mac, you need its original **Secret Key and master password**. There is no password reset service.
3. Optionally enable Touch ID. Keep your master password available for exports, recovery information and security changes.
4. Add records, import a password manager export or merge a portable Flapsy backup. Make a separate encrypted backup and verify it on a clean profile before relying on it.

## ✨ Features

- **Menu bar app** — Click the icon or press `Cmd+Shift+P` to open. No dock icon, no window clutter
- **Logins, cards & notes** — Store passwords, credit/debit cards (Visa, Mastercard, Amex, Discover, UnionPay), and secure notes — all encrypted in one vault
- **TOTP / 2FA** — Add a TOTP secret or `otpauth://` URI to any login and Flapsy generates live 6-digit codes with a countdown timer. No separate authenticator app needed
- **Fuzzy search** — Search field auto-focuses on open (`Cmd+K` shortcut). Fuzzy matching with score-ranked results and character highlighting
- **Password generator** — Generate a random password, an EFF wordlist passphrase (six whole words by default) or a PIN
- **Quick copy** — Copy a password straight from the vault list without opening the detail view
- **Open URL + copy password** — Optional shortcut for a deliberately selected login. Check the destination before pasting
- **Categories & favorites** — Organize your vault with custom color-coded categories and a favorites filter
- **Vault health** — Security score with detection of weak, reused, and duplicate passwords. Edit and fix items inline without leaving the health panel
- **Breach detection** — Optional Have I Been Pwned checks report complete, pending, partial or failed coverage
- **Trash** — Deleted items go to a 30-day trash. Restore mistakes or empty it manually
- **Markdown notes** — Secure notes render markdown (bold, italic, code, links) with a raw/rich toggle
- **Touch ID** — Quick unlock on supported Macs with enrolled fingerprints and Secure Enclave
- **Auto-lock** — Configure 1–30 minutes of inactivity in Flapsy. System sleep and user-switch observers remain active with the idle timer off
- **Clipboard auto-clear** — Saved and generated passwords and Secret Key copies use the same optional 5–120 second timer
- **Import** — Bring your passwords from 1Password, Bitwarden, Chrome, or any generic CSV. Flapsy encrypted backups (`.knox`) too
- **Export** — Encrypted `.knox` backup or plain CSV. Backup reminder if you haven't exported in 30+ days
- **Dark & light mode** — Follows your preference
- **Menu bar icon picker** — Choose your preferred icon style from the settings
- **Window pinning** — Pin the Flapsy popover so it stays open when you click elsewhere
- **Password history** — Retains up to 20 changes per login. Clear a login's history with master-password confirmation. Older files may still contain previous passwords
- **Edit authentication** — Optional new master-password or Touch ID check before editing a login with a password
- **Secret Key** — First shown for up to two minutes during setup or migration. A later reveal requires the master password and expires in 30 seconds. Hiding the window hides the key
- **Updates** — Automatic and on-demand version checks against GitHub Releases. Downloads and installations are manual

## 🔒 Security and privacy

Open **Settings → Security** to see active settings, Secret Key storage and technical details. See [SECURITY.md](SECURITY.md) for private reporting.

| Area | Behavior in 2.7.1 |
|---|---|
| Vault encryption | CryptoKit AES-256-GCM. New writes also have an HMAC-SHA256 over the header and encrypted payload. Legacy GCM-only files remain readable. |
| Key derivation | Argon2id with 128 MiB of memory, three passes and four lanes. HKDF-SHA256 mixes in a separate random 128-bit Secret Key for v2 vaults. |
| Secret Key storage | macOS Keychain. New keys use Secure Enclave wrapping on supported Macs. If wrapping fails, saving the new key fails and can be retried. Macs without Secure Enclave can use Keychain alone. Existing Keychain-only records remain available during migration. The app handles the unwrapped secret in memory. |
| Touch ID | The optional quick-unlock key is encrypted. Access to its Secure Enclave wrapper requires the [current set of enrolled fingerprints](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset). Adding or removing fingers requires re-enrollment. No password-only software fallback for that wrapper. |
| Session memory | Best-effort memory locking and wiping for the dedicated session key buffer. Swift and system frameworks may hold temporary copies. |
| Local files | The vault folder is created with mode `0700`. New vault, backup, salt and export files use mode `0600`. On volumes that support [Complete File Protection](https://developer.apple.com/documentation/foundation/fileprotectiontype/complete), Flapsy applies and checks it before writing data. Destination filesystems and sync services can affect access. |
| Retry delays | Persistent application-level delays start after three failures and grow to 30 seconds. They govern prompts in Flapsy only. |
| Authorization | Both exports, subsequent Emergency Kit reveals, Touch ID enrollment and selected security changes require the master password. Edit authentication does not gate ordinary reveal or copy. |
| Locking | Manual lock ends the session and clears app-owned clipboard content. Sleep, display and session notifications act independently of the idle timer. The screen-lock signal is best effort. Hiding the window usually leaves the vault unlocked. |
| Clipboard | Flapsy marks copies as concealed and clears only its own unchanged pasteboard item. Other apps or Universal Clipboard may already have copied it. |
| Runtime | Hardened Runtime and release-only debugger checks. App Sandbox is currently off. |

### Optional connections and browser access

- **Automatic Update Checks** are on by default. Flapsy checks GitHub’s latest stable release at launch and every six hours while running. Opening the window or waking the Mac also checks if at least 15 minutes have passed since the last attempt. A failed check retries after 15 minutes or waits for GitHub’s rate limit to reset. The preference is mirrored outside the vault so it works before unlock.
- **Settings → General → Check for Updates Now** makes a one-time request even with automatic checks off. It leaves the switch unchanged. GitHub receives the release request and normal connection information, including your IP address. Flapsy sends no vault data or installed version. Downloads open on GitHub and installation is up to you.
- **Breach detection** is off by default. When enabled, Flapsy uses the [Pwned Passwords range API](https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange) over HTTPS. Requests contain five hex digits of a password's SHA-1 hash, with response padding requested. Full passwords and remaining hash digits stay local for this check. The service can see network metadata. Results last for the unlocked session. A failed check does not mean a password is safe.
- **Search Current Browser Site** is off by default. With macOS automation permission, Flapsy reads the active tab URL in a supported browser. Return-to-copy needs a unique saved HTTPS origin and rechecks the browser before copying. Fuzzy matches and learned aliases are for search. The clipboard cannot limit where you paste.

**Keep the vault locked while sharing your screen or letting an agent use your computer.** Keep secrets out of prompts and screenshots. Malware, a compromised operating system or another person with an unlocked session can expose secrets.

### Backups and recovery

| File | How it works |
|---|---|
| `vault.enc` | Live local vault under `~/Library/Application Support/Knox/`. Preserve your original Emergency Kit and master password. Headerless legacy files also need their original `salt.dat`. |
| `vault.enc.bak` | Rolling encrypted copy, replaced on later saves. May need an earlier password. For headerless copies retain `vault.enc.bak.salt` as the associated salt. |
| Portable `.knox` | New v3 backups use their own password with Argon2id and AES-GCM. That password alone opens the file. Use a unique password and keep it outside Flapsy. |
| CSV | Plaintext transfer of active vault items and notes, including passwords and TOTP secrets. Excludes tasks and does not preserve all metadata. Avoid using it as a backup. |

Encrypted export includes active items and notes, tasks, categories and note tags. It omits Trash. **Import merges records** into the current vault. Native records already present by ID keep their local versions. Conflicting category and tag keys are remapped. Device settings, authentication and the destination master password remain local. Use a new empty profile for a clean import.

Keep independent copies separate from the secrets that unlock them. Exports follow the destination you choose, which may be synced. **Start Fresh** keeps an encrypted copy under a unique `Recovery-` folder before removing the active vault and stored key. That copy still needs the old credentials. Use the Emergency Kit for recovery first. Deleting the vault in Settings leaves earlier recovery folders, separate exports and system backups in place.

If recovery succeeds but the Secret Key could not be saved to this Mac, keep the Emergency Kit available. Use the retry option in Settings with the original key and master password. Verify that you can lock and reopen the vault before putting the kit away.

For CSV transfer, use the unmodified file. New Flapsy CSVs mark their format and prefix formula-like fields with an apostrophe. Flapsy removes the added prefix when it reads that format. Older files may have ambiguous apostrophes. Spreadsheet software can change data or interpret formulas. Treat CSV files as sensitive plaintext.

## 💻 Requirements

- macOS 14.0 (Sonoma) or later
- Touch ID hardware (optional, for biometric unlock)

### 🛠️ Building from source

Use Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen). Follow the [license](LICENSE). For a local check, run the tests without launching the app.

```bash
xcodegen generate
xcodebuild test -project Flapsy.xcodeproj -scheme FlapsyTests \
  -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO
```

Tests use synthetic data, temporary storage and an isolated pasteboard. Use a separate macOS test account for interactive builds. A normal app launch uses the same vault path as an installed copy. See the [release checklist](RELEASING.md).

## 📁 Project Structure

```
Flapsy-Password-Manager/
├── Flapsy/                     # Main app source
│   ├── FlapsyApp.swift         # @main entry point
│   ├── AppDelegate.swift       # NSStatusItem + NSWindow + hotkey
│   ├── Models/                 # VaultItem, VaultCategory, VaultData
│   ├── ViewModels/             # VaultViewModel, GeneratorViewModel, SettingsViewModel
│   ├── Views/                  # SwiftUI views (lock screen, vault list, settings, etc.)
│   ├── Services/               # Encryption, storage, clipboard, biometrics, import/export
│   ├── Crypto/Argon2/          # Vendored Argon2id C reference implementation
│   └── Theme/                  # Dark & light theme definitions
├── Tests/                      # Hostless XCTest suite and synthetic legacy fixtures
├── project.yml                 # XcodeGen project definition
├── dist-entitlements.plist     # Distribution entitlements (notarized builds)
└── LICENSE
```

---

## 🗄️ Vault File Format

For the security-curious:

```
Offset  Size    Content
0       4       Magic bytes: "FLPV"
4       4       Version: UInt32 big-endian (2 = Argon2id)
8       32      Salt (authoritative for FLPV files)
40      ...     AES-256-GCM ciphertext (nonce + encrypted JSON + auth tag)
EOF-32   32     HMAC-SHA256 integrity tag over bytes [0..EOF-32]
```

New writes use the embedded salt. After authentication or commit, Flapsy repairs the `salt.dat` mirror if needed. Its SHA-256 checksum detects corruption. Headerless v1 vaults still use the separate salt. HMAC keys are derived separately using HKDF-SHA256 with the label `com.knox.vault-hmac`.

## 🆘 Support

Use [private security reporting](SECURITY.md) for security issues. For other bugs and feature requests, use [GitHub Issues](https://github.com/sprtmed/Flapsy-Password-Manager/issues). Keep passwords, Secret Keys, vault files, backup files and identifying screenshots out of reports.

---

## 🏛️ Why "Flapsy"

Some things are better left unexplained.

---

## 📄 License

Proprietary. Source code is provided for transparency and audit purposes only. See [LICENSE](LICENSE) for details.
