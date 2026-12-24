import Foundation
#if canImport(DeviceCheck)
import DeviceCheck
#endif

/// Result produced by a provider during initial hardware key attestation.
public struct ProviderAttestOutput: Sendable {
    public let keyID: String
    /// JSON-serializable evidence dictionary sent under `evidence` in POST /v1/attest.
    public let evidenceJSON: Data

    public init(keyID: String, evidenceJSON: Data) {
        self.keyID = keyID
        self.evidenceJSON = evidenceJSON
    }
}

/// Hardware or mock attestation provider abstraction.
public protocol AttestationProvider: Sendable {
    var providerID: AttestProviderID { get }
    func prepare() async throws
    func loadExistingKeyID() async throws -> String?
    func attestKey(clientDataHash: Data) async throws -> ProviderAttestOutput
    func generateProof(keyID: String, canonicalString: String, requestHash: Data) async throws -> String
    func invalidateKey(keyID: String) async throws
}

#if canImport(DeviceCheck)
/// Native iOS 16+ Apple App Attest provider backed by DCAppAttestService (Secure Enclave).
@available(iOS 16.0, macOS 14.0, *)
public final class AppAttestProvider: AttestationProvider, @unchecked Sendable {
    public let providerID: AttestProviderID = .iosAppAttest
    private let keyStore: KeyStorage

    public init(keyStore: KeyStorage = KeychainKeyStore()) {
        self.keyStore = keyStore
    }

    public func prepare() async throws {
        guard DCAppAttestService.shared.isSupported else {
            throw AttestError.unsupportedPlatform
        }
        _ = try keyStore.loadKeyID()
    }

    public func loadExistingKeyID() async throws -> String? {
        try keyStore.loadKeyID()
    }

    public func attestKey(clientDataHash: Data) async throws -> ProviderAttestOutput {
        guard DCAppAttestService.shared.isSupported else {
            throw AttestError.unsupportedPlatform
        }
        let stdKeyID: String
        do {
            stdKeyID = try await DCAppAttestService.shared.generateKey()
        } catch {
            throw mapDCError(error)
        }

        let attestationCBOR: Data
        do {
            attestationCBOR = try await DCAppAttestService.shared.attestKey(stdKeyID, clientDataHash: clientDataHash)
        } catch {
            throw mapDCError(error)
        }

        guard let wireKeyID = Base64URL.standardBase64ToBase64URL(stdKeyID) else {
            throw AttestError.invalidInput("failed to convert Apple keyId to base64url")
        }

        try keyStore.saveKeyID(wireKeyID)

        let payload: [String: String] = [
            "key_id": wireKeyID,
            "attestation_object": Base64URL.encodeNoPad(attestationCBOR),
        ]
        let evidenceJSON = try JSONSerialization.data(withJSONObject: payload, options: [])
        return ProviderAttestOutput(keyID: wireKeyID, evidenceJSON: evidenceJSON)
    }

    public func generateProof(keyID: String, canonicalString: String, requestHash: Data) async throws -> String {
        guard DCAppAttestService.shared.isSupported else {
            throw AttestError.unsupportedPlatform
        }
        guard let stdKeyID = Base64URL.base64URLToStandardBase64(keyID) else {
            throw AttestError.invalidKey
        }
        do {
            let assertionCBOR = try await DCAppAttestService.shared.generateAssertion(stdKeyID, clientDataHash: requestHash)
            return Base64URL.encodeNoPad(assertionCBOR)
        } catch {
            throw mapDCError(error)
        }
    }

    public func invalidateKey(keyID: String) async throws {
        try keyStore.deleteKeyID()
    }

    private func mapDCError(_ error: Error) -> AttestError {
        if let dcErr = error as? DCError {
            switch dcErr.code {
            case .invalidKey:
                return .invalidKey
            case .serverUnavailable:
                // Transient Apple outage — caller MUST NOT wipe/rotate key!
                return .transientHardwareError("Apple App Attest server unavailable")
            case .featureUnsupported:
                return .unsupportedPlatform
            default:
                return .transientHardwareError(dcErr.localizedDescription)
            }
        }
        return .transientHardwareError(error.localizedDescription)
    }
}
#endif
