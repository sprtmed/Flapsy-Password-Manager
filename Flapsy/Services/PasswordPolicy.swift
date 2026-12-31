import Foundation

/// Only applied to newly chosen vault and backup passwords. Existing files
/// must continue to accept the exact UTF-8 bytes used to create them.
enum PasswordPolicy {
    static let minimum = 15

    static func problem(_ input: String, confirmation: String) -> String? {
        guard input.count >= minimum else { return "Use at least \(minimum) characters." }
        guard input.utf8.elementsEqual(confirmation.utf8) else { return "Passwords do not match." }
        // Normalize for the local common-password check only.
        let simple = input.lowercased().filter { $0.isLetter || $0.isNumber }
        let common: Set<String> = [
            "password", "password1", "password123", "passw0rd", "masterpassword", "letmein",
            "flapsy", "flapsypassword", "qwerty", "qwerty123", "iloveyou", "12345678",
            "passwordpassword", "password1234567", "password12345678", "password123456789",
            "123456789012345", "1234567890123456", "12345678901234567890", "qwertyuiopasdfgh",
            "letmeinletmeinletmein", "iloveyouiloveyou", "correcthorsebatterystaple",
            "thisismypassword", "thisisapassword", "masterpassword123", "flapsypassword123"
        ]
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || Set(trimmed).count <= 2 || common.contains(simple) {
            return "Choose a less predictable password. Try six random words."
        }
        return nil
    }
}
