package dev.attestkit.core

enum class AttestProviderId(val wireValue: String) {
    IOS_APP_ATTEST("ios_app_attest"),
    ANDROID_KEY_ATTESTATION("android_key_attestation"),
    ANDROID_PLAY_INTEGRITY("android_play_integrity"),
    MOCK("mock"),
    ;

    val isKeyBased: Boolean
        get() = this != ANDROID_PLAY_INTEGRITY
}

enum class TrustTier(val wireValue: String) {
    VERIFIED("VERIFIED"),
    DEGRADED("DEGRADED"),
    UPSTREAM_FAIL_OPEN("UPSTREAM_FAIL_OPEN"),
    SUSPICIOUS("SUSPICIOUS"),
    INVALID("INVALID"),
    ;

    companion object {
        fun fromWire(value: String): TrustTier =
            entries.firstOrNull { it.wireValue == value } ?: INVALID
    }
}

data class TrustVerdict(
    val tier: TrustTier,
    val provider: String,
    val environment: String,
    val keyId: String?,
    val appId: String?,
    val hardwareBacked: Boolean,
    val reasonCodes: List<String>,
    val actionHint: String,
    val remediationHint: String?,
    val enforced: Boolean?,
    val correlationId: String?,
)

data class ChallengeResponse(
    val challengeId: String,
    val nonce: String,
    val issuedAt: Long,
    val expiresAt: Long,
)

data class AttestResponse(
    val keyId: String?,
    val verdict: TrustVerdict,
    val sessionToken: String?,
    val sessionExpiresAt: Long?,
)

data class SessionResponse(
    val sessionToken: String,
    val sessionExpiresAt: Long,
    val verdict: TrustVerdict,
)

sealed class AttestException(message: String, cause: Throwable? = null) : Exception(message, cause) {
    class UnsupportedPlatform(message: String = "Hardware attestation unsupported on this device") : AttestException(message)
    class InvalidInput(message: String) : AttestException(message)
    class PayloadTooLarge(val maxBytes: Int) : AttestException("Request body exceeds maxBodyBytes=$maxBytes")
    class StreamingBodyUnsupported : AttestException("One-shot / streaming request bodies cannot be signed in Mode A")
    class InvalidKey(message: String = "Attested hardware key is missing or invalidated", cause: Throwable? = null) : AttestException(message, cause)
    class TransientHardwareError(message: String, cause: Throwable? = null) : AttestException(message, cause)
    class ReattestRequired(val remediationHint: String?, val retryAfterSeconds: Int?) : AttestException("Server requires re-attestation")
    class ServerError(
        val statusCode: Int,
        val errorCode: String?,
        val remediationHint: String?,
        val correlationId: String?,
        message: String,
    ) : AttestException(message)
    class NetworkError(message: String, cause: Throwable? = null) : AttestException(message, cause)
}

/** Control-plane HTTP request/response abstractions keeping :core decoupled from OkHttp. */
data class TransportRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String> = emptyMap(),
    val body: ByteArray = ByteArray(0),
)

data class TransportResponse(
    val statusCode: Int,
    val headers: Map<String, String>,
    val body: ByteArray,
) {
    fun header(name: String): String? =
        headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
}

interface AttestTransport {
    suspend fun send(request: TransportRequest): TransportResponse
}
