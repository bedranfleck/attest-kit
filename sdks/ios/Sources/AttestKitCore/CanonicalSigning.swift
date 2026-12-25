#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

/// Normative AttestKit v1 canonical signing implementation matching spec/canonical-signing.md.
public enum CanonicalSigning {
    public static let versionPrefix = "attestkit-v1"
    public static let attestPrefix = "attestkit-v1-attest"

    public struct RequestInput: Sendable {
        public let method: String
        public let host: String
        public let rawPathAndQuery: String
        public let contentType: String
        public let rawBody: Data
        public let authorization: String
        public let bindAuthorization: Bool
        public let challengeID: String
        public let nonce: String
        public let timestamp: String
        public let provider: String
        public let keyID: String

        public init(
            method: String,
            host: String,
            rawPathAndQuery: String,
            contentType: String = "",
            rawBody: Data = Data(),
            authorization: String = "",
            bindAuthorization: Bool = false,
            challengeID: String,
            nonce: String,
            timestamp: String = "",
            provider: String,
            keyID: String = ""
        ) {
            self.method = method
            self.host = host
            self.rawPathAndQuery = rawPathAndQuery
            self.contentType = contentType
            self.rawBody = rawBody
            self.authorization = authorization
            self.bindAuthorization = bindAuthorization
            self.challengeID = challengeID
            self.nonce = nonce
            self.timestamp = timestamp
            self.provider = provider
            self.keyID = keyID
        }
    }

    public struct Output: Sendable, Equatable {
        public let canonicalString: String
        public let bodySHA256Hex: String
        public let authSHA256Hex: String
        public let requestHash: Data

        public var requestHashHex: String {
            CanonicalSigning.hexLower(requestHash)
        }

        public var requestHashBase64URL: String {
            Base64URL.encodeNoPad(requestHash)
        }
    }

    /// Computes SHA256("attestkit-v1-attest\n" + nonceB64URL) as 32 raw bytes.
    public static func attestClientDataHash(nonce: String) throws -> Data {
        guard !nonce.isEmpty else {
            throw AttestError.invalidInput("nonce is required")
        }
        guard !hasForbiddenControl(nonce) else {
            throw AttestError.invalidInput("nonce contains forbidden control character")
        }
        let input = "\(attestPrefix)\n\(nonce)"
        let digest = SHA256.hash(data: Data(input.utf8))
        return Data(digest)
    }

    /// Builds the exact 12-line AttestKit v1 canonical signing string and SHA-256 request hash.
    public static func build(_ input: RequestInput) throws -> Output {
        let method = input.method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let host = normalizeHost(input.host)
        let rawURI = input.rawPathAndQuery
        let mediaType = input.contentType.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        guard !method.isEmpty else { throw AttestError.invalidInput("method is required") }
        guard !host.isEmpty else { throw AttestError.invalidInput("host is required") }
        guard rawURI.hasPrefix("/") else { throw AttestError.invalidInput("rawPathAndQuery must start with '/'") }
        guard !input.challengeID.isEmpty else { throw AttestError.invalidInput("challengeID is required") }
        guard !input.nonce.isEmpty else { throw AttestError.invalidInput("nonce is required") }
        guard !input.provider.isEmpty else { throw AttestError.invalidInput("provider is required") }

        let fields: [(String, String)] = [
            ("method", method),
            ("host", host),
            ("rawPathAndQuery", rawURI),
            ("contentType", mediaType),
            ("challengeID", input.challengeID),
            ("nonce", input.nonce),
            ("timestamp", input.timestamp),
            ("provider", input.provider),
            ("keyID", input.keyID),
        ]
        for (name, val) in fields where hasForbiddenControl(val) {
            throw AttestError.invalidInput("\(name) contains forbidden control character")
        }

        let bodyHex = hexLower(Data(SHA256.hash(data: input.rawBody)))

        let authHex: String
        if input.bindAuthorization {
            guard !input.authorization.isEmpty else {
                throw AttestError.invalidInput("authorization required when bindAuthorization=true")
            }
            guard !hasForbiddenControl(input.authorization) else {
                throw AttestError.invalidInput("authorization contains forbidden control character")
            }
            authHex = hexLower(Data(SHA256.hash(data: Data(input.authorization.utf8))))
        } else {
            authHex = ""
        }

        let lines = [
            versionPrefix,
            method,
            host,
            rawURI,
            mediaType,
            bodyHex,
            authHex,
            input.challengeID,
            input.nonce,
            input.timestamp,
            input.provider,
            input.keyID,
        ]
        let canonicalString = lines.joined(separator: "\n")
        let reqHash = Data(SHA256.hash(data: Data(canonicalString.utf8)))

        return Output(
            canonicalString: canonicalString,
            bodySHA256Hex: bodyHex,
            authSHA256Hex: authHex,
            requestHash: reqHash
        )
    }

    /// Lowercases host and strips default HTTP/HTTPS ports (:80, :443).
    public static func normalizeHost(_ host: String) -> String {
        var h = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if h.hasSuffix(":443") {
            h.removeLast(4)
        } else if h.hasSuffix(":80") {
            h.removeLast(3)
        }
        return h
    }

    /// Extracts exact wire percent-encoded path + query from a URL (never uses URL.path).
    public static func rawPathAndQuery(from url: URL) throws -> String {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: true) else {
            throw AttestError.invalidInput("unable to parse URL components")
        }
        let encodedPath = components.percentEncodedPath.isEmpty ? "/" : components.percentEncodedPath
        if let encodedQuery = components.percentEncodedQuery {
            return "\(encodedPath)?\(encodedQuery)"
        }
        // Preserve explicit trailing '?' if present on the raw URL string.
        let abs = url.absoluteString
        let withoutFragment = abs.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? abs
        if withoutFragment.hasSuffix("?") {
            return "\(encodedPath)?"
        }
        return encodedPath
    }

    /// Extracts host[:port] from a URL using normalizeHost.
    public static func hostHeader(from url: URL) throws -> String {
        guard let host = url.host, !host.isEmpty else {
            throw AttestError.invalidInput("URL is missing host")
        }
        if let port = url.port {
            return normalizeHost("\(host):\(port)")
        }
        return normalizeHost(host)
    }

    public static func hexLower(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func hasForbiddenControl(_ s: String) -> Bool {
        s.utf8.contains { $0 == 0x0D || $0 == 0x0A || $0 == 0x00 }
    }
}

/// RFC 4648 Section 5 unpadded Base64URL encoding helpers.
public enum Base64URL {
    public static func encodeNoPad(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ string: String) -> Data? {
        var b64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: b64)
    }

    /// Converts Apple's standard base64 keyId (+, /, =) into unpadded base64url.
    public static func standardBase64ToBase64URL(_ std: String) -> String? {
        guard let raw = Data(base64Encoded: std) else { return nil }
        return encodeNoPad(raw)
    }

    /// Converts unpadded base64url keyId back into Apple's standard base64 format.
    public static func base64URLToStandardBase64(_ b64url: String) -> String? {
        guard let raw = decode(b64url) else { return nil }
        return raw.base64EncodedString()
    }
}
