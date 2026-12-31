import Foundation
import LocalAuthentication

/// Handles Touch ID authentication.
final class BiometricService {
    static let shared = BiometricService()

    private init() {}

    var isBiometricAvailable: Bool {
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }
}
