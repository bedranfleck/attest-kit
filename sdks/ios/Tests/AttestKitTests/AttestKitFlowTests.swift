import AttestKitCore
import AttestKitTesting
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest

private final class StubTransport: AttestTransport, @unchecked Sendable {
    private let lock = NSLock()
    var challengeCounter = 0
    var attestCounter = 0

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let path = request.url?.path ?? ""
        let url = request.url ?? URL(string: "https://attest.example.com")!

        if path.hasSuffix("/v1/challenges") {
            lock.lock()
            challengeCounter += 1
            let n = challengeCounter
            lock.unlock()
            let now = Int64(Date().timeIntervalSince1970)
            let payload: [String: Any] = [
                "challenge_id": "v1.ch\(n).hmac",
                "nonce": "nonce-\(n)-abcdefghijklmnopqrstuvwxyz123456",
                "issued_at": now,
                "expires_at": now + 120,
            ]
            let data = try JSONSerialization.data(withJSONObject: payload)
            return (data, HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }

        if path.hasSuffix("/v1/attest") {
            lock.lock()
            attestCounter += 1
            lock.unlock()
            let body = try JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]
            let evidence = body?["evidence"] as? [String: Any]
            let keyID = evidence?["key_id"] as? String ?? "mock-key"
            let now = Int64(Date().timeIntervalSince1970)
            let payload: [String: Any] = [
                "key_id": keyID,
                "session_token": "jwt-\(keyID)",
                "session_expires_at": now + 900,
                "verdict": [
                    "tier": "VERIFIED",
                    "provider": "mock",
                    "environment": "mock",
                    "key_id": keyID,
                    "app_id": "com.example.wallet",
                    "hardware_backed": false,
                    "reason_codes": ["MOCK_PROVIDER"],
                    "action_hint": "ALLOW",
                ],
            ]
            let data = try JSONSerialization.data(withJSONObject: payload)
            return (data, HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }

        return (Data(), HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!)
    }
}

final class AttestKitFlowTests: XCTestCase {
    func testModeASigningModeBSessionAndSingleFlightReattest() async throws {
        let mockProvider = MockAttestationProvider()
        let transport = StubTransport()
        let kit = AttestKit(config: AttestConfig(
            baseURL: URL(string: "https://attest.example.com")!,
            appID: "com.example.wallet",
            provider: mockProvider,
            transport: transport,
            maxBodyBytes: 64
        ))

        try await kit.prepare()
        let attResp = try await kit.attest(issueSession: true)
        XCTAssertEqual(attResp.verdict.tier, .verified)
        let originalKeyID = try XCTUnwrap(attResp.keyID)
        XCTAssertEqual(mockProvider.attestCallCount, 1)

        // Cached Mode B session token should return without hitting /v1/sessions.
        let tok = try await kit.sessionToken()
        XCTAssertEqual(tok, "jwt-\(originalKeyID)")

        // Prefetch challenge + Mode A raw signing primitive.
        try await kit.prefetchChallenge()
        let chBefore = transport.challengeCounter
        let (headers, usedKeyID) = try await kit.signHeaders(
            method: "POST",
            host: "api.example.com",
            rawPathAndQuery: "/v1/transfers/tx-1",
            contentType: "application/json",
            rawBody: Data("{\"amount\":100}".utf8),
            authorization: "Bearer user-jwt",
            bindAuthorization: true
        )
        XCTAssertEqual(transport.challengeCounter, chBefore, "should consume prefetched challenge")
        XCTAssertEqual(usedKeyID, originalKeyID)
        XCTAssertEqual(headers["X-Attest-Mode"], "proof")
        XCTAssertEqual(headers["X-Attest-Auth-Bound"], "1")
        XCTAssertNotNil(headers["X-Attest-Proof"])

        // Oversized body must fail fast before signing.
        do {
            _ = try await kit.signHeaders(
                method: "POST",
                host: "api.example.com",
                rawPathAndQuery: "/v1/transfers/tx-2",
                rawBody: Data(repeating: 0x41, count: 128)
            )
            XCTFail("expected payloadTooLarge")
        } catch let err as AttestError {
            XCTAssertEqual(err, .payloadTooLarge(maxBytes: 64))
        }

        // Stampede protection: 5 concurrent reAttestIfNeeded(failedKeyID: originalKeyID) calls
        // must result in ONLY ONE key rotation!
        let rotatedKeyIDs = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<5 {
                group.addTask {
                    try await kit.reAttestIfNeeded(failedKeyID: originalKeyID)
                }
            }
            var out: [String] = []
            for try await k in group {
                out.append(k)
            }
            return out
        }
        XCTAssertEqual(mockProvider.attestCallCount, 2, "5 concurrent failures must only rotate once")
        XCTAssertEqual(Set(rotatedKeyIDs).count, 1)
        XCTAssertNotEqual(rotatedKeyIDs[0], originalKeyID)
    }
}
