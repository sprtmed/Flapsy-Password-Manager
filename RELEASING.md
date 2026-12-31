# Flapsy release checks

This checklist covers the local 2.7.1 candidate, build 124. A test build or ad-hoc package is never a release asset. Use synthetic records and a separate macOS account for interactive tests. Keep production vaults out of development and test builds.

## Automated checks

Use the selected full Xcode installation and XcodeGen. Generate the project from the proposed release commit, then run each mode separately. The test target compiles app sources without starting the app delegate. Keep the C implementation optimized during instrumented runs so the full-cost Argon2id work fits the test timeouts. This does not reduce its memory, passes or lanes.

```bash
xcodegen generate
xcodebuild test -project Flapsy.xcodeproj -scheme FlapsyTests \
  -destination 'platform=macOS' -enableCodeCoverage YES GCC_OPTIMIZATION_LEVEL=2 CODE_SIGNING_ALLOWED=NO
xcodebuild test -project Flapsy.xcodeproj -scheme FlapsyTests \
  -destination 'platform=macOS' -enableAddressSanitizer YES GCC_OPTIMIZATION_LEVEL=2 CODE_SIGNING_ALLOWED=NO
xcodebuild test -project Flapsy.xcodeproj -scheme FlapsyTests \
  -destination 'platform=macOS' -enableThreadSanitizer YES GCC_OPTIMIZATION_LEVEL=2 CODE_SIGNING_ALLOWED=NO
xcodebuild test -project Flapsy.xcodeproj -scheme FlapsyTests \
  -destination 'platform=macOS' -enableUndefinedBehaviorSanitizer YES GCC_OPTIMIZATION_LEVEL=2 CODE_SIGNING_ALLOWED=NO
xcodebuild test -project Flapsy.xcodeproj -scheme FlapsyTests \
  -configuration Release -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO
```

Check test counts, failures, **skips**, runtime diagnostics and the synthetic screen attachments in the result bundle. Run the full suite on an unlocked Secure Enclave Mac and require zero skips there. The hardware control calls CryptoKit directly. If macOS denies key creation, the suite checks that Flapsy refuses to provision a weaker key and marks the two tests that require successful device-key creation as skipped. Rerun those tests after unlocking. The fixed compatibility fixtures under `Tests/Fixtures` were generated with the v2.6.10 sources using disposable credentials. Never substitute files from a real vault.

To exercise an additional filesystem, set `TEST_RUNNER_FLAPSY_TEST_ROOT` to an existing, private directory on a disposable test volume when invoking `xcodebuild test`. The test target creates unique fixture directories there. The independent file protection control still uses the standard temporary directory. Repeat the ordinary suite on the Mac's internal storage without this variable set.

Build the app for both architectures. Keep output separate from any installed copy.

```bash
work="$(mktemp -d)"
xcodebuild build -project Flapsy.xcodeproj -scheme Flapsy -configuration Release \
  -destination 'generic/platform=macOS' -derivedDataPath "$work/derived" \
  ARCHS='arm64 x86_64' ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO
app="$work/derived/Build/Products/Release/Flapsy.app"
Scripts/test-package.sh "$app"
```

The packaging check signs a **copy** ad hoc, verifies the distribution entitlements and Hardened Runtime, unpacks a test ZIP, then mounts its own test DMG read-only and compares both apps. It does not publish or use a signing identity. Discard its test artifacts after inspection.

## Device and upgrade checks

Record the build, architecture, macOS version and result for each check. Include macOS 14 and a current macOS release, Apple silicon and Intel where available. Use a disposable account for any enrollment change.

- [ ] Verify first setup and upgrades from 2.6.10 and 2.7.0, including a profile with no previous shortcut and one with an active 2.7.0 shortcut. Preserve the old vault, salt, original Emergency Kit and master password. Confirm ordinary password unlock, legacy Touch ID retirement after successful password unlock, and upgrade cancellation.
- [ ] Test a signed 2.6.10 writer and 2.7.1 reader under the same isolated test identity. Check the exact local service and account. Missing legacy entries should skip deletion. Verify removal without reading any legacy key bytes. A record that remains present or unreadable must block enrollment with a useful warning. Confirm all disposable shortcuts are gone after testing.
- [ ] On a Developer ID signed app, enroll Touch ID, cancel and retry, restart and unlock. Check that removing or adding a test fingerprint invalidates the wrapper. Verify master-password access, re-enrollment, disabling Touch ID, password changes and behavior with Touch ID unavailable.
- [ ] Check the actual Keychain and Secure Enclave storage status. On a clean test profile, recover with both the original Secret Key and password. If saving the key fails, check the warning and the retry flow.
- [ ] Check the vault folder mode after upgrading and verify the vault, rolling copy, salt and both export formats use owner-only files. On supported volumes, verify Complete File Protection survives replacement. When a protected write is denied, the previous copy should remain readable after unlock. Repeat with synthetic data on an external test volume.
- [ ] With the idle timer off, lock the screen, sleep the display, sleep the Mac and switch users separately. Return to a locked vault without residual notes, imports, password drafts or recovery information. With the timer on, verify activity in another app does not extend the session.
- [ ] Check the global shortcut, browser automation consent and denial, changed tabs and nonmatching sites. Try the keyboard shortcut in Safari and Chrome with disposable accounts. Confirm copy, timeout, lock and quit using the actual pasteboard.
- [ ] Export active test records and restore on a fresh profile. Verify logins, cards, TOTP data, notes, tasks, categories, tags and history. Check cancel, insufficient storage and lock during a file dialog. Verify that imported settings do not enable device authentication.
- [ ] Verify update checks independently from HIBP with a controlled network. Cover launch, reopening within and after 15 minutes, wake, a six-hour timer and recovery from offline and rate-limited responses. Check that opting out stops automatic requests, the manual button still works, and an update opens the fixed GitHub release page. Check that logs exclude sensitive URLs and credentials.
- [ ] Have another reviewer inspect the authentication, storage, recovery, migration and packaging changes. Record the reviewed commit and any residual risks.

## Distribution after approval

Build again from the exact reviewed commit in a trusted environment. Do not expose signing, publishing or notarization credentials to untrusted code or pull-request jobs.

1. Check the bundle ID, version, build number, supported architectures, minimum OS and distribution entitlements. Sign the app using the intended Developer ID Application identity, Hardened Runtime, a secure timestamp and `dist-entitlements.plist`. Verify with `codesign --verify --strict --deep --all-architectures`. Inspect the signed entitlements. Never ship a debug or ad-hoc identity.
2. Submit a ZIP of that signed app to Apple's notary service. Require an accepted result, inspect the log, then staple and validate the **app**. Rebuild the final ZIP from the stapled app. ZIP files themselves cannot carry a stapled ticket.
3. Build the final DMG from the same stapled app. Sign the outer DMG with the Developer ID Application identity and a timestamp, then notarize, staple and validate the **DMG**. Do not modify the signed contents afterward.
4. Verify both finished assets with the command below. Then test each download in a clean environment. Assess Gatekeeper and test offline first launch with quarantine intact.
5. Record the SHA-256 digests of both final assets. Check that the release notes include the Touch ID migration warning and backup guidance. Publish the exact reviewed version and assets only after sign-off. Verify the served files against the recorded digests.

Run this on the final ZIP and DMG from the reviewed build, using their actual file paths.

```bash
Scripts/test-package.sh --verify-release /path/to/Flapsy.zip /path/to/Flapsy.dmg
```

In this mode the script never re-signs the assets. It checks the Developer ID Application certificate and team, validates stapled tickets for both apps and the DMG, runs macOS distribution checks, compares the executables and property lists, checks both slices and prints SHA-256 digests. A failure blocks distribution. Inspect the temporary files if needed, then discard the printed temporary directory.

Follow Apple's [Mac distribution packaging](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution), [code signing requirements](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements) and [notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow) instructions for signing and stapling.
