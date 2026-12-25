import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public enum AttestProviderID: String, Codable, Sendable {
    case iosAppAttest = "ios_app_attest"
    case androidKeyAttestation = "android_key_attestation"
    case androidPlayIntegrity = "android_play_integrity"
    case mock = "mock"
}

public enum TrustTier: String, Codable, Sendable {
    case verified = "VERIFIED"
    case degraded = "DEGRADED"
    case upstreamFailOpen = "UPSTREAM_FAIL_OPEN"
    case suspicious = "SUSPICIOUS"
    case invalid = "INVALID"
}

public struct TrustVerdict: Codable, Sendable, Equatable {
    public let tier: TrustTier
    public let provider: String
    public let environment: String
    public let keyID: String?
    public let appID: String?
    public let hardwareBacked: Bool
    public let reasonCodes: [String]
    public let actionHint: String
    public let remediationHint: String?
    public let enforced: Bool?
    public let correlationID: String?

    enum CodingKeys: String, CodingKey {
        case tier
        case provider
        case environment
        case keyID = "key_id"
        case appID = "app_id"
        case hardwareBacked = "hardware_backed"
        case reasonCodes = "reason_codes"
        case actionHint = "action_hint"
        case remediationHint = "remediation_hint"
        case enforced
        case correlationID = "correlation_id"
    }
}

public struct ChallengeResponse: Codable, Sendable {
    public let challengeID: String
    public let nonce: String
    public let issuedAt: Int64
    public let expiresAt: Int64

    enum CodingKeys: String, CodingKey {
        case challengeID = "challenge_id"
        case nonce
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
    }
}

public struct AttestResponse: Codable, Sendable {
    public let keyID: String?
    public let verdict: TrustVerdict
    public let sessionToken: String?
    public let sessionExpiresAt: Int64?

    enum CodingKeys: String, CodingKey {
        case keyID = "key_id"
        case verdict
        case sessionToken = "session_token"
        case sessionExpiresAt = "session_expires_at"
    }
}

public struct SessionResponse: Codable, Sendable {
    public let sessionToken: String
    public let sessionExpiresAt: Int64
    public let verdict: TrustVerdict

    enum CodingKeys: String, CodingKey {
        case sessionToken = "session_token"
        case sessionExpiresAt = "session_expires_at"
        case verdict
    }
}

public enum AttestError: Error, Sendable, Equatable {
    case unsupportedPlatform
    case invalidInput(String)
    case payloadTooLarge(maxBytes: Int)
    case streamingBodyUnsupported
    case invalidKey
    case transientHardwareError(String)
    case keychainLocked
    case reattestRequired(remediation: String?, retryAfterSeconds: Int?)
    case serverError(statusCode: Int, code: String?, message: String, correlationID: String?)
    case networkError(String)
}

/// Pluggable HTTP transport for control-plane requests (/v1/challenges, /v1/attest, /v1/sessions).
/// Must NOT pass through the host app's AttestKit signing interceptor to avoid recursion.
public protocol AttestTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// Clean default URLSession transport isolated from host-app interceptors.
public final class DefaultURLSessionTransport: AttestTransport, @unchecked Sendable {
    private let session: URLSession

    public init(configuration: URLSessionConfiguration = .ephemeral) {
        self.session = URLSession(configuration: configuration)
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        #if canImport(FoundationNetworking)
        let (data, response): (Data, URLResponse) = try await withCheckedThrowingContinuation { continuation in
            let task = session.dataTask(with: request) { data, response, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                guard let response else {
                    continuation.resume(throwing: AttestError.networkError("empty response"))
                    return
                }
                continuation.resume(returning: (data ?? Data(), response))
            }
            task.resume()
        }
        #else
        let (data, response) = try await session.data(for: request)
        #endif
        guard let httpResp = response as? HTTPURLResponse else {
            throw AttestError.networkError("non-HTTP response")
        }
        return (data, httpResp)
    }
}
