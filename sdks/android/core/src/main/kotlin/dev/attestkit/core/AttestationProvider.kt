package dev.attestkit.core

/** Output produced by an AttestationProvider during initial attestation. */
data class ProviderAttestOutput(
    val providerId: AttestProviderId,
    val keyId: String?,
    /** JSON object string placed under `evidence` in POST /v1/attest. */
    val evidenceJson: String,
)

/** Hardware, Play Integrity, or mock attestation provider contract. */
interface AttestationProvider {
    val providerId: AttestProviderId

    suspend fun prepare()

    suspend fun loadExistingKeyId(): String?

    suspend fun attest(clientDataHash: ByteArray): ProviderAttestOutput

    suspend fun generateProof(
        keyId: String?,
        canonicalString: String,
        requestHash: ByteArray,
    ): String

    suspend fun invalidateKey(keyId: String?)
}
