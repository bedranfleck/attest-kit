import Foundation
#if canImport(Security)
import Security
#endif

/// Local key-ID persistence abstraction.
public protocol KeyStorage: Sendable {
    func loadKeyID() throws -> String?
    func saveKeyID(_ keyID: String) throws
    func deleteKeyID() throws
}

/// Thread-safe in-memory key store for tests.
public final class InMemoryKeyStore: KeyStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var keyID: String?

    public init(initialKeyID: String? = nil) {
        self.keyID = initialKeyID
    }

    public func loadKeyID() throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        return keyID
    }

    public func saveKeyID(_ keyID: String) throws {
        lock.lock()
        defer { lock.unlock() }
        self.keyID = keyID
    }

    public func deleteKeyID() throws {
        lock.lock()
        defer { lock.unlock() }
        self.keyID = nil
    }
}

#if canImport(Security)
/// Hardened Apple Keychain store for App Attest key IDs:
/// - Mandates kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly (never syncs via iCloud Keychain
///   and remains readable during background tasks/pushes after first unlock).
/// - Uses a UserDefaults install sentinel (cleared on app uninstall) because Keychain items
///   survive uninstall while Secure Enclave App Attest keys do not.
/// - Distinguishes errSecItemNotFound from errSecInteractionNotAllowed so transient locks never
///   wipe or rotate the device's attested key.
public final class KeychainKeyStore: KeyStorage, @unchecked Sendable {
    private let service: String
    private let account: String
    private let sentinelKey: String
    private let defaults: UserDefaults
    private let lock = NSLock()

    public init(
        service: String = "dev.attestkit.keychain",
        account: String = "app_attest_key_id",
        defaults: UserDefaults = .standard
    ) {
        self.service = service
        self.account = account
        self.sentinelKey = "dev.attestkit.install_sentinel.\(service).\(account)"
        self.defaults = defaults
    }

    public func loadKeyID() throws -> String? {
        lock.lock()
        defer { lock.unlock() }

        // If UserDefaults sentinel is absent, this is a fresh install (or reinstall):
        // wipe any orphaned Keychain keyId left behind from a prior install.
        if !defaults.bool(forKey: sentinelKey) {
            try deleteUnlocked()
            return nil
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data, let keyID = String(data: data, encoding: .utf8) else {
                return nil
            }
            return keyID
        case errSecItemNotFound:
            return nil
        case errSecInteractionNotAllowed:
            // Device is locked before first unlock — DO NOT treat as missing key!
            throw AttestError.keychainLocked
        default:
            throw AttestError.transientHardwareError("Keychain read failed with OSStatus \(status)")
        }
    }

    public func saveKeyID(_ keyID: String) throws {
        lock.lock()
        defer { lock.unlock() }

        guard let data = keyID.data(using: .utf8) else {
            throw AttestError.invalidInput("invalid UTF-8 keyID")
        }
        try deleteUnlocked()

        let attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else {
            if status == errSecInteractionNotAllowed {
                throw AttestError.keychainLocked
            }
            throw AttestError.transientHardwareError("Keychain write failed with OSStatus \(status)")
        }
        defaults.set(true, forKey: sentinelKey)
    }

    public func deleteKeyID() throws {
        lock.lock()
        defer { lock.unlock() }
        try deleteUnlocked()
        defaults.removeObject(forKey: sentinelKey)
    }

    private func deleteUnlocked() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            if status == errSecInteractionNotAllowed {
                throw AttestError.keychainLocked
            }
            throw AttestError.transientHardwareError("Keychain delete failed with OSStatus \(status)")
        }
    }
}
#endif
