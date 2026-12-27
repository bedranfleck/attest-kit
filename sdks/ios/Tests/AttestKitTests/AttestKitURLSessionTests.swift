import AttestKitCore
import AttestKitTesting
import AttestKitURLSession
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest

private final class URLSessionStubTransport: AttestTransport, @unchecked Sendable {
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
                "challenge_id": "v1.urlch\(n).hmac",
                "nonce": "nonce-url-\(n)-abcdefghijklmnopqrstuvwxyz1234",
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
            let keyID = evidence?["key_id"] as? String ?? "mock-url-key"
            let now = Int64(Date().timeIntervalSince1970)
            let payload: [String: Any] = [
                "key_id": keyID,
                "session_token": "jwt-url-\(keyID)",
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

private final class StubURLProtocol: URLProtocol {
    private static let lock = NSLock()
    private static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    static func setHandler(_ newHandler: ((URLRequest) throws -> (HTTPURLResponse, Data))?) {
        lock.lock()
        handler = newHandler
        lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        Self.lock.lock()
        let currentHandler = Self.handler
        Self.lock.unlock()

        guard let currentHandler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (resp, data) = try currentHandler(request)
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class AttestKitURLSessionTests: XCTestCase {
    override func tearDown() {
        StubURLProtocol.setHandler(nil)
        super.tearDown()
    }

    func testPerformSignedRequestSingleRetryOnReattestRequiredAndModeB() async throws {
        let mockProvider = MockAttestationProvider()
        let transport = URLSessionStubTransport()
        let kit = AttestKit(config: AttestConfig(
            baseURL: URL(string: "https://attest.example.com")!,
            appID: "com.example.wallet",
            provider: mockProvider,
            transport: transport,
            maxBodyBytes: 64
        ))

        try await kit.prepare()
        let initialAttest = try await kit.attest(issueSession: true)
        let firstKeyID = try XCTUnwrap(initialAttest.keyID)

        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubURLProtocol.self]
        let urlSession = URLSession(configuration: config)
        let akSession = AttestKitURLSession(kit: kit, session: urlSession)

        // 1. Streaming body must fail fast.
        var streamReq = URLRequest(url: URL(string: "https://api.example.com/v1/upload")!)
        streamReq.httpMethod = "POST"
        streamReq.httpBodyStream = InputStream(data: Data("abc".utf8))
        do {
            _ = try await akSession.performSignedRequest(streamReq)
            XCTFail("expected streamingBodyUnsupported")
        } catch let err as AttestError {
            XCTAssertEqual(err, .streamingBodyUnsupported)
        }

        // 2. Oversized body must fail fast before network call.
        var bigReq = URLRequest(url: URL(string: "https://api.example.com/v1/transfers")!)
        bigReq.httpMethod = "POST"
        bigReq.httpBody = Data(repeating: 0x42, count: 128)
        do {
            _ = try await akSession.performSignedRequest(bigReq)
            XCTFail("expected payloadTooLarge")
        } catch let err as AttestError {
            XCTAssertEqual(err, .payloadTooLarge(maxBytes: 64))
        }

        // 3. Mode A signed request hits 401 REATTEST_REQUIRED once -> rotates key -> retries once -> 200 OK.
        let attemptsLock = NSLock()
        var seenKeyIDs: [String] = []
        StubURLProtocol.setHandler { req in
            let url = req.url ?? URL(string: "https://api.example.com/v1/transfers")!
            let kid = req.value(forHTTPHeaderField: "X-Attest-Key-Id") ?? ""
            XCTAssertEqual(req.value(forHTTPHeaderField: "X-Attest-Mode"), "proof")
            XCTAssertEqual(req.value(forHTTPHeaderField: "X-Attest-Auth-Bound"), "1")
            XCTAssertNotNil(req.value(forHTTPHeaderField: "X-Attest-Proof"))

            attemptsLock.lock()
            seenKeyIDs.append(kid)
            let attempt = seenKeyIDs.count
            attemptsLock.unlock()

            if attempt == 1 {
                let resp = HTTPURLResponse(
                    url: url,
                    statusCode: 401,
                    httpVersion: nil,
                    headerFields: ["X-Attest-Error": "REATTEST_REQUIRED"]
                )!
                return (resp, Data("{\"error\":\"REATTEST_REQUIRED\"}".utf8))
            }
            let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, Data("{\"ok\":true}".utf8))
        }

        var transferReq = URLRequest(url: URL(string: "https://api.example.com/v1/transfers")!)
        transferReq.httpMethod = "POST"
        transferReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        transferReq.setValue("Bearer user-jwt", forHTTPHeaderField: "Authorization")
        transferReq.httpBody = Data("{\"amt\":50}".utf8)

        let (respData, respHTTP) = try await akSession.performSignedRequest(transferReq, bindAuthorization: true)
        XCTAssertEqual(respHTTP.statusCode, 200)
        XCTAssertEqual(String(data: respData, encoding: .utf8), "{\"ok\":true}")
        XCTAssertEqual(seenKeyIDs.count, 2, "must retry exactly once after REATTEST_REQUIRED")
        XCTAssertEqual(seenKeyIDs[0], firstKeyID)
        XCTAssertNotEqual(seenKeyIDs[1], firstKeyID)
        XCTAssertEqual(mockProvider.attestCallCount, 2)

        // 4. Mode B session request attaches X-Attest-Mode: session and X-Attest-Session.
        var capturedMode: String?
        var capturedSession: String?
        StubURLProtocol.setHandler { req in
            let url = req.url ?? URL(string: "https://api.example.com/v1/feed")!
            capturedMode = req.value(forHTTPHeaderField: "X-Attest-Mode")
            capturedSession = req.value(forHTTPHeaderField: "X-Attest-Session")
            let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, Data("{\"items\":[]}".utf8))
        }

        let feedReq = URLRequest(url: URL(string: "https://api.example.com/v1/feed")!)
        let (_, feedHTTP) = try await akSession.performSessionRequest(feedReq)
        XCTAssertEqual(feedHTTP.statusCode, 200)
        XCTAssertEqual(capturedMode, "session")
        XCTAssertTrue(capturedSession?.hasPrefix("jwt-url-") == true)
    }
}
