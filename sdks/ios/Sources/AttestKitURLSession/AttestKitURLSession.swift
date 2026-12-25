import AttestKitCore
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// High-level URLSession wrapper for AttestKit Mode A (per-request proof with automatic
/// single-retry REATTEST_REQUIRED recovery) and Mode B (stateless ES256 session JWT).
public final class AttestKitURLSession: @unchecked Sendable {
    private let kit: AttestKit
    private let session: URLSession

    public init(kit: AttestKit, session: URLSession = .shared) {
        self.kit = kit
        self.session = session
    }

    /// Signs `request` with Mode A headers, executes it on `session`, and automatically
    /// recovers + retries AT MOST ONCE if the server responds with `401 + X-Attest-Error: REATTEST_REQUIRED`.
    public func performSignedRequest(
        _ request: URLRequest,
        bindAuthorization: Bool = false
    ) async throws -> (Data, HTTPURLResponse) {
        if request.httpBodyStream != nil {
            throw AttestError.streamingBodyUnsupported
        }
        let body = request.httpBody ?? Data()
        let maxBytes = await kit.maxBodyBytes
        if body.count > maxBytes {
            throw AttestError.payloadTooLarge(maxBytes: maxBytes)
        }

        let (signedReq, usedKeyID) = try await attachModeAHeaders(
            to: request,
            rawBody: body,
            bindAuthorization: bindAuthorization
        )
        let (data, httpResp) = try await send(signedReq)

        if httpResp.statusCode == 401,
           httpResp.value(forHTTPHeaderField: "X-Attest-Error") == "REATTEST_REQUIRED" {
            if let retrySec = httpResp.value(forHTTPHeaderField: "Retry-After").flatMap(Int.init), retrySec > 0, retrySec <= 10 {
                try await Task.sleep(nanoseconds: UInt64(retrySec) * 1_000_000_000)
            }
            _ = try await kit.reAttestIfNeeded(failedKeyID: usedKeyID)
            let (retriedReq, _) = try await attachModeAHeaders(
                to: request,
                rawBody: body,
                bindAuthorization: bindAuthorization
            )
            return try await send(retriedReq)
        }
        return (data, httpResp)
    }

    /// Attaches Mode B ES256 session headers (`X-Attest-Mode: session`, `X-Attest-Session`)
    /// and executes the request.
    public func performSessionRequest(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let token = try await kit.sessionToken()
        var mutable = request
        mutable.setValue("1", forHTTPHeaderField: "X-Attest-Version")
        mutable.setValue("session", forHTTPHeaderField: "X-Attest-Mode")
        mutable.setValue(token, forHTTPHeaderField: "X-Attest-Session")
        return try await send(mutable)
    }

    private func attachModeAHeaders(
        to request: URLRequest,
        rawBody: Data,
        bindAuthorization: Bool
    ) async throws -> (URLRequest, String) {
        guard let url = request.url else {
            throw AttestError.invalidInput("URLRequest missing URL")
        }
        let method = request.httpMethod ?? "GET"
        let host = try CanonicalSigning.hostHeader(from: url)
        let rawPath = try CanonicalSigning.rawPathAndQuery(from: url)
        let contentType = request.value(forHTTPHeaderField: "Content-Type") ?? ""
        let authorization = request.value(forHTTPHeaderField: "Authorization") ?? ""

        let (headers, usedKeyID) = try await kit.signHeaders(
            method: method,
            host: host,
            rawPathAndQuery: rawPath,
            contentType: contentType,
            rawBody: rawBody,
            authorization: authorization,
            bindAuthorization: bindAuthorization
        )
        var signed = request
        for (k, v) in headers {
            signed.setValue(v, forHTTPHeaderField: k)
        }
        return (signed, usedKeyID)
    }

    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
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
