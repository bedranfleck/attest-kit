import AttestKitCore
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

/// Compile-time isolated mock attestation provider (lives exclusively in `AttestKitTesting`).
/// Wire-compatible with `verifier-go/pkg/provider/mock` (-tags attestkit_mock builds):
/// generates an in-memory ECDSA P-256 key, exports SPKI PEM, and signs Mode A canonical strings
/// as ASN.1 DER SHA256withECDSA.
public final class MockAttestationProvider: AttestationProvider, @unchecked Sendable {
    public let providerID: AttestProviderID = .mock
    private let lock = NSLock()
    private var privateKey: P256.Signing.PrivateKey?
    private var keyID: String?
    public private(set) var attestCallCount = 0

    public init() {}

    public func prepare() async throws {}

    public func loadExistingKeyID() async throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        return keyID
    }

    public func attestKey(clientDataHash: Data) async throws -> ProviderAttestOutput {
        let priv = P256.Signing.PrivateKey()
        let spkiDER = priv.publicKey.derRepresentation
        let spkiPEM = priv.publicKey.pemRepresentation
        let idHash = Data(SHA256.hash(data: spkiDER))
        let wireKeyID = Base64URL.encodeNoPad(idHash)

        lock.lock()
        self.privateKey = priv
        self.keyID = wireKeyID
        self.attestCallCount += 1
        lock.unlock()

        let payload: [String: String] = [
            "key_id": wireKeyID,
            "public_key_pem": spkiPEM,
            "simulated_tier": "VERIFIED",
        ]
        let evidenceJSON = try JSONSerialization.data(withJSONObject: payload, options: [])
        return ProviderAttestOutput(keyID: wireKeyID, evidenceJSON: evidenceJSON)
    }

    public func generateProof(keyID: String, canonicalString: String, requestHash: Data) async throws -> String {
        lock.lock()
        let priv = self.privateKey
        let current = self.keyID
        lock.unlock()

        guard let priv, current == keyID else {
            throw AttestError.invalidKey
        }
        let signature = try priv.signature(for: Data(canonicalString.utf8))
        return Base64URL.encodeNoPad(signature.derRepresentation)
    }

    public func invalidateKey(keyID: String) async throws {
        lock.lock()
        self.privateKey = nil
        self.keyID = nil
        lock.unlock()
    }
}
