# Reporting a security issue

Please [report a vulnerability privately through GitHub](https://github.com/sprtmed/Flapsy-Password-Manager/security/advisories/new). Keep reports out of public issues, discussions and pull requests while they are being assessed.

Include the app version and build, macOS version, Mac architecture, relevant settings, expected behavior and the result you observed. Describe how to reproduce it with a new test vault and invented records.

Never send real credentials, Emergency Kits, vault or backup files, Keychain data, signing credentials or screenshots containing secrets. Redact personal paths, clipboard contents and URLs, including breach-check prefixes.

The latest published release and the current development branch are the starting points for triage. If you see a problem when upgrading from an older release, include both version numbers. Test only with systems and disposable records you control.

## Maintainer checks

Review changes to authentication, file formats, key storage, exports and recovery independently before release. Run the [release checklist](RELEASING.md) on synthetic data. Keep signing and notarization credentials off machines and jobs that execute untrusted contributions. Never publish test credentials from real systems.
