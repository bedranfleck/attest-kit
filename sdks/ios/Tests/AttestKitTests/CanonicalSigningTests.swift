import AttestKitCore
import Foundation
import XCTest

final class CanonicalSigningTests: XCTestCase {
    private struct GoldenFile: Decodable {
        let version: String
        let attestChallengeVector: AttestVector
        let requestVectors: [RequestVector]

        enum CodingKeys: String, CodingKey {
            case version
            case attestChallengeVector = "attest_challenge_vector"
            case requestVectors = "request_vectors"
        }
    }

    private struct AttestVector: Decodable {
        let nonce: String
        let clientDataHashHex: String
        let clientDataHashBase64URL: String

        enum CodingKeys: String, CodingKey {
            case nonce
            case clientDataHashHex = "client_data_hash_hex"
            case clientDataHashBase64URL = "client_data_hash_base64url"
        }
    }

    private struct RequestVector: Decodable {
        let name: String
        let input: Input
        let expected: Expected

        struct Input: Decodable {
            let method: String
            let host: String
            let rawPathAndQuery: String
            let contentType: String
            let bodyUTF8: String
            let authorization: String
            let bindAuthorization: Bool
            let challengeID: String
            let nonce: String
            let timestamp: String
            let provider: String
            let keyID: String

            enum CodingKeys: String, CodingKey {
                case method, host, authorization, nonce, timestamp, provider
                case rawPathAndQuery = "raw_path_and_query"
                case contentType = "content_type"
                case bodyUTF8 = "body_utf8"
                case bindAuthorization = "bind_authorization"
                case challengeID = "challenge_id"
                case keyID = "key_id"
            }
        }

        struct Expected: Decodable {
            let bodySHA256Hex: String
            let authSHA256Hex: String
            let canonicalString: String
            let requestHashHex: String
            let requestHashBase64URL: String

            enum CodingKeys: String, CodingKey {
                case bodySHA256Hex = "body_sha256_hex"
                case authSHA256Hex = "auth_sha256_hex"
                case canonicalString = "canonical_string"
                case requestHashHex = "request_hash_hex"
                case requestHashBase64URL = "request_hash_base64url"
            }
        }
    }

    func testGoldenVectorsMatchSpec() throws {
        // Navigate from sdks/ios/Tests/AttestKitTests/CanonicalSigningTests.swift -> repo root
        let fileURL = URL(fileURLWithPath: #filePath)
        let repoRoot = fileURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let vectorURL = repoRoot.appendingPathComponent("spec/vectors/canonical-signing.json")
        let data = try Data(contentsOf: vectorURL)
        let golden = try JSONDecoder().decode(GoldenFile.self, from: data)

        // Verify /v1/attest challenge hash vector
        let attHash = try CanonicalSigning.attestClientDataHash(nonce: golden.attestChallengeVector.nonce)
        XCTAssertEqual(CanonicalSigning.hexLower(attHash), golden.attestChallengeVector.clientDataHashHex)
        XCTAssertEqual(Base64URL.encodeNoPad(attHash), golden.attestChallengeVector.clientDataHashBase64URL)

        // Verify all Mode A request vectors
        for vec in golden.requestVectors {
            let out = try CanonicalSigning.build(CanonicalSigning.RequestInput(
                method: vec.input.method,
                host: vec.input.host,
                rawPathAndQuery: vec.input.rawPathAndQuery,
                contentType: vec.input.contentType,
                rawBody: Data(vec.input.bodyUTF8.utf8),
                authorization: vec.input.authorization,
                bindAuthorization: vec.input.bindAuthorization,
                challengeID: vec.input.challengeID,
                nonce: vec.input.nonce,
                timestamp: vec.input.timestamp,
                provider: vec.input.provider,
                keyID: vec.input.keyID
            ))
            XCTAssertEqual(out.bodySHA256Hex, vec.expected.bodySHA256Hex, "body hash mismatch on \(vec.name)")
            XCTAssertEqual(out.authSHA256Hex, vec.expected.authSHA256Hex, "auth hash mismatch on \(vec.name)")
            XCTAssertEqual(out.canonicalString, vec.expected.canonicalString, "canonical string mismatch on \(vec.name)")
            XCTAssertEqual(out.requestHashHex, vec.expected.requestHashHex, "request hash hex mismatch on \(vec.name)")
            XCTAssertEqual(out.requestHashBase64URL, vec.expected.requestHashBase64URL, "request hash b64url mismatch on \(vec.name)")
        }
    }

    func testRawPathPreservesPercentEncodingAndTrailingQuestionMark() throws {
        let u1 = try XCTUnwrap(URL(string: "https://api.example.com:8443/v1/items/foo%2Fbar%20baz?tag=a+b&tag=c%20d"))
        XCTAssertEqual(try CanonicalSigning.rawPathAndQuery(from: u1), "/v1/items/foo%2Fbar%20baz?tag=a+b&tag=c%20d")
        XCTAssertEqual(try CanonicalSigning.hostHeader(from: u1), "api.example.com:8443")

        let u2 = try XCTUnwrap(URL(string: "https://edge.example.com:443/v1/profile?"))
        XCTAssertEqual(try CanonicalSigning.rawPathAndQuery(from: u2), "/v1/profile?")
        XCTAssertEqual(try CanonicalSigning.hostHeader(from: u2), "edge.example.com")
    }

    func testBase64StandardToBase64URLRoundTrip() {
        let raw = Data((0..<32).map(UInt8.init))
        let std = raw.base64EncodedString()
        let b64url = Base64URL.standardBase64ToBase64URL(std)
        XCTAssertNotNil(b64url)
        XCTAssertFalse(b64url!.contains("+"))
        XCTAssertFalse(b64url!.contains("/"))
        XCTAssertFalse(b64url!.contains("="))
        XCTAssertEqual(Base64URL.base64URLToStandardBase64(b64url!), std)
    }

    func testControlCharRejection() {
        XCTAssertThrowsError(try CanonicalSigning.build(CanonicalSigning.RequestInput(
            method: "POST",
            host: "api.example.com",
            rawPathAndQuery: "/v1/transfers",
            challengeID: "v1.a.b\ninjected",
            nonce: "nonce",
            provider: "ios_app_attest"
        )))
    }
}
