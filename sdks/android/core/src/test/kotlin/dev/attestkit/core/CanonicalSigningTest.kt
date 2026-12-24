package dev.attestkit.core

import org.json.JSONObject
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class CanonicalSigningTest {

    @Test
    fun `matches normative spec golden vectors`() {
        // Resolve spec/vectors/canonical-signing.json from sdks/android/core
        val vectorFile = File("../../../spec/vectors/canonical-signing.json").canonicalFile
        val root = JSONObject(vectorFile.readText(Charsets.UTF_8))

        val attVec = root.getJSONObject("attest_challenge_vector")
        val attHash = CanonicalSigning.attestClientDataHash(attVec.getString("nonce"))
        assertEquals(attVec.getString("client_data_hash_hex"), CanonicalSigning.hexLower(attHash))
        assertEquals(attVec.getString("client_data_hash_base64url"), Base64URL.encodeNoPad(attHash))

        val reqVectors = root.getJSONArray("request_vectors")
        for (i in 0 until reqVectors.length()) {
            val vec = reqVectors.getJSONObject(i)
            val name = vec.getString("name")
            val inp = vec.getJSONObject("input")
            val exp = vec.getJSONObject("expected")

            val out = CanonicalSigning.build(
                CanonicalSigning.RequestInput(
                    method = inp.getString("method"),
                    host = inp.getString("host"),
                    rawPathAndQuery = inp.getString("raw_path_and_query"),
                    contentType = inp.getString("content_type"),
                    rawBody = inp.getString("body_utf8").toByteArray(Charsets.UTF_8),
                    authorization = inp.getString("authorization"),
                    bindAuthorization = inp.getBoolean("bind_authorization"),
                    challengeId = inp.getString("challenge_id"),
                    nonce = inp.getString("nonce"),
                    timestamp = inp.getString("timestamp"),
                    provider = inp.getString("provider"),
                    keyId = inp.getString("key_id"),
                )
            )
            assertEquals(exp.getString("body_sha256_hex"), out.bodySha256Hex, "body hash on $name")
            assertEquals(exp.getString("auth_sha256_hex"), out.authSha256Hex, "auth hash on $name")
            assertEquals(exp.getString("canonical_string"), out.canonicalString, "canonical string on $name")
            assertEquals(exp.getString("request_hash_hex"), out.requestHashHex, "req hash hex on $name")
            assertEquals(exp.getString("request_hash_base64url"), out.requestHashBase64Url, "req hash b64url on $name")
        }
    }

    @Test
    fun `pure kotlin Base64URL round-trips arbitrary bytes`() {
        for (len in 0..67) {
            val raw = ByteArray(len) { ((it * 37 + 11) and 0xFF).toByte() }
            val encoded = Base64URL.encodeNoPad(raw)
            assertContentEquals(raw, Base64URL.decode(encoded), "round-trip failed for len=$len")
        }
    }

    @Test
    fun `rejects forbidden control characters and missing auth when bound`() {
        assertFailsWith<AttestException.InvalidInput> {
            CanonicalSigning.build(
                CanonicalSigning.RequestInput(
                    method = "POST",
                    host = "api.example.com",
                    rawPathAndQuery = "/v1/transfers",
                    challengeId = "v1.a.b\ninjected",
                    nonce = "nonce",
                    provider = "android_key_attestation",
                )
            )
        }
        assertFailsWith<AttestException.InvalidInput> {
            CanonicalSigning.build(
                CanonicalSigning.RequestInput(
                    method = "POST",
                    host = "api.example.com",
                    rawPathAndQuery = "/v1/transfers",
                    bindAuthorization = true,
                    authorization = "",
                    challengeId = "v1.a.b",
                    nonce = "nonce",
                    provider = "android_key_attestation",
                )
            )
        }
    }
}
