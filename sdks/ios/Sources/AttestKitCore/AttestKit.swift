import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public struct AttestConfig: Sendable {
    public let baseURL: URL
    public let appID: String
    public let provider: AttestationProvider
    public let transport: AttestTransport
    public let maxBodyBytes: Int
    public let reattestCooldownSeconds: TimeInterval

    public init(
        baseURL: URL,
        appID: String,
        provider: AttestationProvider,
        transport: AttestTransport = DefaultURLSessionTransport(),
        maxBodyBytes: Int = 256 * 1024,
        reattestCooldownSeconds: TimeInterval = 5
    ) {
        self.baseURL = baseURL
        self.appID = appID
        self.provider = provider
        self.transport = transport
        self.maxBodyBytes = maxBodyBytes
        self.reattestCooldownSeconds = reattestCooldownSeconds
    }
}

/// Core thread-safe Swift actor managing hardware attestation lifecycle, single-flight
/// coalescing, challenge prefetching, raw Mode A header signing (ready for RN/Flutter/Ktor/URLSession),
/// Mode B ES256 session caching, and stampede-safe key recovery.
public actor AttestKit {
    private let config: AttestConfig

    private var currentKeyID: String?
    private var isPrepared = false

    private var cachedSessionToken: String?
    private var cachedSessionExpiresAt: Date?

    private var prefetchedChallenge: ChallengeResponse?

    // Single-flight tasks to prevent concurrent stampedes.
    private var inFlightAttest: Task<AttestResponse, Error>?
    private var inFlightSession: Task<String, Error>?
    private var lastReattestAt: Date?

    private let decoder = JSONDecoder()

    public init(config: AttestConfig) {
        self.config = config
    }

    /// Warms up the underlying attestation provider and loads any persisted key ID.
    public func prepare() async throws {
        if isPrepared { return }
        try await config.provider.prepare()
        currentKeyID = try await config.provider.loadExistingKeyID()
        isPrepared = true
    }

    /// Idempotently establishes hardware attestation. Coalesces concurrent callers.
    public func attest(issueSession: Bool = true) async throws -> AttestResponse {
        if let existingTask = inFlightAttest {
            return try await existingTask.value
        }
        let task = Task<AttestResponse, Error> {
            try await self.performAttest(issueSession: issueSession)
        }
        inFlightAttest = task
        defer { inFlightAttest = nil }
        return try await task.value
    }

    /// Optionally prefetches a fresh Mode A assert challenge (valid for 120s) to hide
    /// the extra challenge round-trip on latency-sensitive flows like checkout or login.
    public func prefetchChallenge() async throws {
        let keyID = try await ensureAttestedKeyID()
        let ch = try await requestChallenge(purpose: "assert", keyID: keyID)
        prefetchedChallenge = ch
    }

    /// Low-level Mode A header signing primitive decoupled from URLSession so React Native,
    /// Flutter, Alamofire, and GraphQL clients can wrap AttestKitCore cleanly.
    public func signHeaders(
        method: String,
        host: String,
        rawPathAndQuery: String,
        contentType: String = "",
        rawBody: Data = Data(),
        authorization: String = "",
        bindAuthorization: Bool = false
    ) async throws -> (headers: [String: String], usedKeyID: String) {
        if rawBody.count > config.maxBodyBytes {
            throw AttestError.payloadTooLarge(maxBytes: config.maxBodyBytes)
        }
        let keyID = try await ensureAttestedKeyID()
        let ch = try await nextAssertChallenge(keyID: keyID)
        let ts = String(Int64(Date().timeIntervalSince1970))

        let canon = try CanonicalSigning.build(CanonicalSigning.RequestInput(
            method: method,
            host: host,
            rawPathAndQuery: rawPathAndQuery,
            contentType: contentType,
            rawBody: rawBody,
            authorization: authorization,
            bindAuthorization: bindAuthorization,
            challengeID: ch.challengeID,
            nonce: ch.nonce,
            timestamp: ts,
            provider: config.provider.providerID.rawValue,
            keyID: keyID
        ))

        let proof: String
        do {
            proof = try await config.provider.generateProof(
                keyID: keyID,
                canonicalString: canon.canonicalString,
                requestHash: canon.requestHash
            )
        } catch AttestError.invalidKey {
            // Local Secure Enclave key is gone (e.g., reinstall); wipe and re-attest once.
            _ = try await reAttestIfNeeded(failedKeyID: keyID)
            let freshKeyID = try await ensureAttestedKeyID()
            let freshCh = try await requestChallenge(purpose: "assert", keyID: freshKeyID)
            let freshCanon = try CanonicalSigning.build(CanonicalSigning.RequestInput(
                method: method,
                host: host,
                rawPathAndQuery: rawPathAndQuery,
                contentType: contentType,
                rawBody: rawBody,
                authorization: authorization,
                bindAuthorization: bindAuthorization,
                challengeID: freshCh.challengeID,
                nonce: freshCh.nonce,
                timestamp: ts,
                provider: config.provider.providerID.rawValue,
                keyID: freshKeyID
            ))
            let freshProof = try await config.provider.generateProof(
                keyID: freshKeyID,
                canonicalString: freshCanon.canonicalString,
                requestHash: freshCanon.requestHash
            )
            var hdrs: [String: String] = [
                "X-Attest-Version": "1",
                "X-Attest-Mode": "proof",
                "X-Attest-Provider": config.provider.providerID.rawValue,
                "X-Attest-Key-Id": freshKeyID,
                "X-Attest-Challenge-Id": freshCh.challengeID,
                "X-Attest-Nonce": freshCh.nonce,
                "X-Attest-Timestamp": ts,
                "X-Attest-Proof": freshProof,
            ]
            if bindAuthorization { hdrs["X-Attest-Auth-Bound"] = "1" }
            return (hdrs, freshKeyID)
        }

        var hdrs: [String: String] = [
            "X-Attest-Version": "1",
            "X-Attest-Mode": "proof",
            "X-Attest-Provider": config.provider.providerID.rawValue,
            "X-Attest-Key-Id": keyID,
            "X-Attest-Challenge-Id": ch.challengeID,
            "X-Attest-Nonce": ch.nonce,
            "X-Attest-Timestamp": ts,
            "X-Attest-Proof": proof,
        ]
        if bindAuthorization {
            hdrs["X-Attest-Auth-Bound"] = "1"
        }
        return (hdrs, keyID)
    }

    /// Returns a cached Mode B ES256 session JWT, proactively refreshing 60s before expiry.
    public func sessionToken() async throws -> String {
        if let tok = cachedSessionToken,
           let exp = cachedSessionExpiresAt,
           exp.timeIntervalSinceNow > 60 {
            return tok
        }
        if let existing = inFlightSession {
            return try await existing.value
        }
        let task = Task<String, Error> {
            try await self.refreshSessionToken()
        }
        inFlightSession = task
        defer { inFlightSession = nil }
        return try await task.value
    }

    /// Stampede-safe key rotation: only wipes and re-attests if `failedKeyID` matches
    /// the current active key ID. Concurrent 401 REATTEST_REQUIRED failures coalesce cleanly
    /// into a single rotation instead of rotating N times sequentially.
    @discardableResult
    public func reAttestIfNeeded(failedKeyID: String) async throws -> String {
        if let existing = inFlightAttest {
            let res = try await existing.value
            return res.keyID ?? currentKeyID ?? ""
        }
        if let cur = currentKeyID, cur != failedKeyID {
            // Another concurrent request already rotated the key!
            return cur
        }
        if let last = lastReattestAt, Date().timeIntervalSince(last) < config.reattestCooldownSeconds {
            if let cur = currentKeyID, cur != failedKeyID {
                return cur
            }
        }
        try await config.provider.invalidateKey(keyID: failedKeyID)
        currentKeyID = nil
        cachedSessionToken = nil
        cachedSessionExpiresAt = nil
        prefetchedChallenge = nil
        lastReattestAt = Date()

        let resp = try await attest(issueSession: true)
        return resp.keyID ?? currentKeyID ?? ""
    }

    public func activeKeyID() -> String? {
        currentKeyID
    }

    public var maxBodyBytes: Int {
        config.maxBodyBytes
    }

    // MARK: - Private

    private func ensureAttestedKeyID() async throws -> String {
        if !isPrepared {
            try await prepare()
        }
        if let cur = currentKeyID, !cur.isEmpty {
            return cur
        }
        let resp = try await attest(issueSession: true)
        if let k = resp.keyID ?? currentKeyID, !k.isEmpty {
            return k
        }
        throw AttestError.invalidKey
    }

    private func performAttest(issueSession: Bool) async throws -> AttestResponse {
        if !isPrepared {
            try await prepare()
        }
        let ch = try await requestChallenge(purpose: "attest", keyID: nil)
        let clientDataHash = try CanonicalSigning.attestClientDataHash(nonce: ch.nonce)
        let out = try await config.provider.attestKey(clientDataHash: clientDataHash)

        let evidenceObj = try JSONSerialization.jsonObject(with: out.evidenceJSON, options: [])
        let bodyObj: [String: Any] = [
            "provider": config.provider.providerID.rawValue,
            "challenge_id": ch.challengeID,
            "nonce": ch.nonce,
            "app_id": config.appID,
            "issue_session": issueSession,
            "evidence": evidenceObj,
        ]
        let bodyData = try JSONSerialization.data(withJSONObject: bodyObj, options: [])

        let url = config.baseURL.appendingPathComponent("v1/attest")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = bodyData

        let (data, httpResp) = try await config.transport.send(req)
        try throwIfHTTPError(data: data, response: httpResp)

        let decoded = try decoder.decode(AttestResponse.self, from: data)
        currentKeyID = decoded.keyID ?? out.keyID
        if let tok = decoded.sessionToken, let exp = decoded.sessionExpiresAt {
            cachedSessionToken = tok
            cachedSessionExpiresAt = Date(timeIntervalSince1970: TimeInterval(exp))
        }
        return decoded
    }

    private func refreshSessionToken() async throws -> String {
        if currentKeyID == nil {
            let att = try await attest(issueSession: true)
            if let tok = att.sessionToken {
                return tok
            }
        }
        let url = config.baseURL.appendingPathComponent("v1/sessions")
        let host = try CanonicalSigning.hostHeader(from: url)
        let rawPath = try CanonicalSigning.rawPathAndQuery(from: url)
        let (headers, _) = try await signHeaders(
            method: "POST",
            host: host,
            rawPathAndQuery: rawPath,
            contentType: "application/json",
            rawBody: Data()
        )
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (k, v) in headers {
            req.setValue(v, forHTTPHeaderField: k)
        }
        let (data, httpResp) = try await config.transport.send(req)
        try throwIfHTTPError(data: data, response: httpResp)

        let decoded = try decoder.decode(SessionResponse.self, from: data)
        cachedSessionToken = decoded.sessionToken
        cachedSessionExpiresAt = Date(timeIntervalSince1970: TimeInterval(decoded.sessionExpiresAt))
        return decoded.sessionToken
    }

    private func nextAssertChallenge(keyID: String) async throws -> ChallengeResponse {
        if let cached = prefetchedChallenge {
            prefetchedChallenge = nil
            // Keep a 10-second safety margin before server expiry.
            if TimeInterval(cached.expiresAt) - Date().timeIntervalSince1970 > 10 {
                return cached
            }
        }
        return try await requestChallenge(purpose: "assert", keyID: keyID)
    }

    private func requestChallenge(purpose: String, keyID: String?) async throws -> ChallengeResponse {
        let url = config.baseURL.appendingPathComponent("v1/challenges")
        var bodyObj: [String: String] = [
            "purpose": purpose,
            "provider": config.provider.providerID.rawValue,
        ]
        if let keyID, !keyID.isEmpty {
            bodyObj["key_id"] = keyID
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: bodyObj, options: [])

        let (data, httpResp) = try await config.transport.send(req)
        try throwIfHTTPError(data: data, response: httpResp)
        return try decoder.decode(ChallengeResponse.self, from: data)
    }

    private func throwIfHTTPError(data: Data, response: HTTPURLResponse) throws {
        guard (200...299).contains(response.statusCode) else {
            let errCode = response.value(forHTTPHeaderField: "X-Attest-Error")
            let remediation = response.value(forHTTPHeaderField: "X-Attest-Remediation")
            let corrID = response.value(forHTTPHeaderField: "X-Attest-Correlation-Id")
            let retryAfter = response.value(forHTTPHeaderField: "Retry-After").flatMap(Int.init)
            if response.statusCode == 401 && errCode == "REATTEST_REQUIRED" {
                throw AttestError.reattestRequired(remediation: remediation, retryAfterSeconds: retryAfter)
            }
            let msg = String(data: data, encoding: .utf8) ?? "HTTP \(response.statusCode)"
            throw AttestError.serverError(statusCode: response.statusCode, code: errCode, message: msg, correlationID: corrID)
        }
    }
}
