package dev.attestkit.testing

import dev.attestkit.core.AttestException
import dev.attestkit.core.AttestProviderId
import dev.attestkit.core.AttestationProvider
import dev.attestkit.core.Base64URL
import dev.attestkit.core.CanonicalSigning
import dev.attestkit.core.ProviderAttestOutput
import org.json.JSONObject
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicInteger

/**
 * Compile-time isolated mock provider (lives exclusively in `:testing` — NEVER include in release builds).
 * Wire-compatible with `verifier-go/pkg/provider/mock` (-tags attestkit_mock):
 * generates an ECDSA P-256 keypair, exports SPKI PEM, and signs Mode A canonical strings
 * as strict ASN.1 DER SHA256withECDSA.
 */
class MockAttestationProvider : AttestationProvider {
    override val providerId: AttestProviderId = AttestProviderId.MOCK

    @Volatile private var keyPair: KeyPair? = null
    @Volatile private var keyId: String? = null
    val attestCallCount = AtomicInteger(0)

    override suspend fun prepare() = Unit

    override suspend fun loadExistingKeyId(): String? = keyId

    override suspend fun attest(clientDataHash: ByteArray): ProviderAttestOutput {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()

        val spki = kp.public.encoded
        val spkiHash = CanonicalSigning.sha256(spki)
        val wireKeyId = Base64URL.encodeNoPad(spkiHash)
        val pem = buildString {
            appendLine("-----BEGIN PUBLIC KEY-----")
            val b64 = Base64URL.encodeStd(spki)
            for (i in b64.indices step 64) {
                appendLine(b64.substring(i, minOf(i + 64, b64.length)))
            }
            append("-----END PUBLIC KEY-----")
        }

        keyPair = kp
        keyId = wireKeyId
        attestCallCount.incrementAndGet()

        val evidence = JSONObject()
            .put("key_id", wireKeyId)
            .put("public_key_pem", pem)
            .put("simulated_tier", "VERIFIED")
            .toString()

        return ProviderAttestOutput(
            providerId = providerId,
            keyId = wireKeyId,
            evidenceJson = evidence,
        )
    }

    override suspend fun generateProof(
        keyId: String?,
        canonicalString: String,
        requestHash: ByteArray,
    ): String {
        val kp = keyPair
        if (kp == null || this.keyId != keyId) {
            throw AttestException.InvalidKey("mock key not initialized or mismatch")
        }
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(kp.private)
        sig.update(canonicalString.toByteArray(Charsets.UTF_8))
        return Base64URL.encodeNoPad(sig.sign())
    }

    override suspend fun invalidateKey(keyId: String?) {
        keyPair = null
        this.keyId = null
    }
}
