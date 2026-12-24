package dev.attestkit.core

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

data class AttestConfig(
    val baseUrl: String,
    val appId: String,
    val provider: AttestationProvider,
    val transport: AttestTransport,
    val maxBodyBytes: Int = 256 * 1024,
    val reattestCooldownMs: Long = 5_000L,
)

data class SignedHeadersResult(
    val headers: Map<String, String>,
    val usedKeyId: String?,
)

/**
 * Coroutine-safe AttestKit client managing hardware attestation, single-flight coalescing,
 * challenge prefetching, raw Mode A header signing (ready for OkHttp, Ktor, React Native, Flutter),
 * Mode B ES256 session caching, and stampede-safe key rotation.
 */
class AttestKit(
    private val config: AttestConfig,
    private val nowMs: () -> Long = System::currentTimeMillis,
) {
    private val baseUrl = config.baseUrl.trimEnd('/')
    private val prepareMutex = Mutex()
    private val attestMutex = Mutex()
    private val sessionMutex = Mutex()
    private val challengeMutex = Mutex()

    @Volatile private var prepared = false
    @Volatile private var currentKeyId: String? = null
    @Volatile private var cachedSessionToken: String? = null
    @Volatile private var cachedSessionExpiresAtMs: Long = 0L
    @Volatile private var lastReattestAtMs: Long = 0L

    private var prefetchedChallenge: ChallengeResponse? = null

    val maxBodyBytes: Int get() = config.maxBodyBytes
    fun activeKeyId(): String? = currentKeyId

    /** Warms up the provider (off cold-start critical path) and loads persisted key state. */
    suspend fun prepare() {
        if (prepared) return
        prepareMutex.withLock {
            if (prepared) return
            config.provider.prepare()
            currentKeyId = config.provider.loadExistingKeyId()
            prepared = true
        }
    }

    /** Idempotently establishes attestation; concurrent callers coalesce behind attestMutex. */
    suspend fun attest(issueSession: Boolean = true): AttestResponse = attestMutex.withLock {
        if (!prepared) prepare()
        performAttestLocked(issueSession)
    }

    /** Prefetches a single Mode A assert challenge (valid for 120s) to hide the extra RTT. */
    suspend fun prefetchChallenge() {
        val keyId = ensureAttestedKeyId()
        val ch = requestChallenge(purpose = "assert", keyId = keyId)
        challengeMutex.withLock {
            prefetchedChallenge = ch
        }
    }

    /**
     * Low-level Mode A header signing primitive decoupled from OkHttp so Ktor, React Native,
     * and Flutter wrappers can integrate directly against :core.
     */
    suspend fun signHeaders(
        method: String,
        host: String,
        rawPathAndQuery: String,
        contentType: String = "",
        rawBody: ByteArray = ByteArray(0),
        authorization: String = "",
        bindAuthorization: Boolean = false,
    ): SignedHeadersResult {
        if (rawBody.size > config.maxBodyBytes) {
            throw AttestException.PayloadTooLarge(config.maxBodyBytes)
        }
        val keyId = ensureAttestedKeyId()
        val ch = nextAssertChallenge(keyId)
        val ts = (nowMs() / 1000L).toString()

        val canon = CanonicalSigning.build(
            CanonicalSigning.RequestInput(
                method = method,
                host = host,
                rawPathAndQuery = rawPathAndQuery,
                contentType = contentType,
                rawBody = rawBody,
                authorization = authorization,
                bindAuthorization = bindAuthorization,
                challengeId = ch.challengeId,
                nonce = ch.nonce,
                timestamp = ts,
                provider = config.provider.providerId.wireValue,
                keyId = keyId ?: "",
            )
        )

        val proof = try {
            config.provider.generateProof(keyId, canon.canonicalString, canon.requestHash)
        } catch (e: AttestException.InvalidKey) {
            if (!config.provider.providerId.isKeyBased) throw e
            val freshKeyId = reAttestIfNeeded(failedKeyId = keyId)
            val freshCh = requestChallenge(purpose = "assert", keyId = freshKeyId)
            val freshCanon = CanonicalSigning.build(
                CanonicalSigning.RequestInput(
                    method = method,
                    host = host,
                    rawPathAndQuery = rawPathAndQuery,
                    contentType = contentType,
                    rawBody = rawBody,
                    authorization = authorization,
                    bindAuthorization = bindAuthorization,
                    challengeId = freshCh.challengeId,
                    nonce = freshCh.nonce,
                    timestamp = ts,
                    provider = config.provider.providerId.wireValue,
                    keyId = freshKeyId ?: "",
                )
            )
            val freshProof = config.provider.generateProof(freshKeyId, freshCanon.canonicalString, freshCanon.requestHash)
            return SignedHeadersResult(
                headers = buildModeAHeaders(freshKeyId, freshCh, ts, freshProof, bindAuthorization),
                usedKeyId = freshKeyId,
            )
        }

        return SignedHeadersResult(
            headers = buildModeAHeaders(keyId, ch, ts, proof, bindAuthorization),
            usedKeyId = keyId,
        )
    }

    /** Returns a cached Mode B ES256 session JWT, proactively refreshing 60s before expiry. */
    suspend fun sessionToken(): String {
        val tok = cachedSessionToken
        if (tok != null && cachedSessionExpiresAtMs - nowMs() > 60_000L) {
            return tok
        }
        return sessionMutex.withLock {
            val recheck = cachedSessionToken
            if (recheck != null && cachedSessionExpiresAtMs - nowMs() > 60_000L) {
                return@withLock recheck
            }
            if (config.provider.providerId.isKeyBased && currentKeyId == null) {
                val att = attest(issueSession = true)
                if (att.sessionToken != null) return@withLock att.sessionToken
            }
            val url = "$baseUrl/v1/sessions"
            val uri = URI.create(url)
            val host = CanonicalSigning.normalizeHost(
                if (uri.port > 0) "${uri.host}:${uri.port}" else uri.host
            )
            val rawPath = uri.rawPath.ifEmpty { "/v1/sessions" }
            val signed = signHeaders(
                method = "POST",
                host = host,
                rawPathAndQuery = rawPath,
                contentType = "application/json",
            )
            val reqHeaders = mutableMapOf("Content-Type" to "application/json")
            reqHeaders.putAll(signed.headers)
            val resp = config.transport.send(
                TransportRequest(method = "POST", url = url, headers = reqHeaders)
            )
            throwIfHttpError(resp)
            val decoded = parseSessionResponse(String(resp.body, Charsets.UTF_8))
            cachedSessionToken = decoded.sessionToken
            cachedSessionExpiresAtMs = decoded.sessionExpiresAt * 1000L
            decoded.sessionToken
        }
    }

    /**
     * Stampede-safe key recovery: rotates ONLY if [failedKeyId] still equals the active key ID.
     * Multiple concurrent 401 REATTEST_REQUIRED failures coalesce into a single re-attestation.
     */
    suspend fun reAttestIfNeeded(failedKeyId: String?): String? = attestMutex.withLock {
        val cur = currentKeyId
        if (cur != null && failedKeyId != null && cur != failedKeyId) {
            return@withLock cur
        }
        if (nowMs() - lastReattestAtMs < config.reattestCooldownMs && cur != null && cur != failedKeyId) {
            return@withLock cur
        }
        config.provider.invalidateKey(failedKeyId)
        currentKeyId = null
        cachedSessionToken = null
        cachedSessionExpiresAtMs = 0L
        challengeMutex.withLock { prefetchedChallenge = null }
        lastReattestAtMs = nowMs()

        val resp = performAttestLocked(issueSession = true)
        resp.keyId ?: currentKeyId
    }

    private suspend fun ensureAttestedKeyId(): String? {
        if (!prepared) prepare()
        if (!config.provider.providerId.isKeyBased) {
            return null
        }
        val cur = currentKeyId
        if (!cur.isNullOrEmpty()) return cur
        val resp = attest(issueSession = true)
        return resp.keyId ?: currentKeyId ?: throw AttestException.InvalidKey()
    }

    private suspend fun performAttestLocked(issueSession: Boolean): AttestResponse {
        val ch = requestChallenge(purpose = "attest", keyId = null)
        val clientDataHash = CanonicalSigning.attestClientDataHash(ch.nonce)
        val out = config.provider.attest(clientDataHash)

        val bodyJson = JSONObject()
            .put("provider", out.providerId.wireValue)
            .put("challenge_id", ch.challengeId)
            .put("nonce", ch.nonce)
            .put("app_id", config.appId)
            .put("issue_session", issueSession)
            .put("evidence", JSONObject(out.evidenceJson))
            .toString()

        val resp = config.transport.send(
            TransportRequest(
                method = "POST",
                url = "$baseUrl/v1/attest",
                headers = mapOf("Content-Type" to "application/json"),
                body = bodyJson.toByteArray(Charsets.UTF_8),
            )
        )
        throwIfHttpError(resp)
        val decoded = parseAttestResponse(String(resp.body, Charsets.UTF_8))
        if (out.providerId.isKeyBased) {
            currentKeyId = decoded.keyId ?: out.keyId
        }
        if (decoded.sessionToken != null && decoded.sessionExpiresAt != null) {
            cachedSessionToken = decoded.sessionToken
            cachedSessionExpiresAtMs = decoded.sessionExpiresAt * 1000L
        }
        return decoded
    }

    private suspend fun nextAssertChallenge(keyId: String?): ChallengeResponse {
        val cached = challengeMutex.withLock {
            val c = prefetchedChallenge
            prefetchedChallenge = null
            c
        }
        if (cached != null && (cached.expiresAt * 1000L) - nowMs() > 10_000L) {
            return cached
        }
        return requestChallenge(purpose = "assert", keyId = keyId)
    }

    private suspend fun requestChallenge(purpose: String, keyId: String?): ChallengeResponse {
        val body = JSONObject()
            .put("purpose", purpose)
            .put("provider", config.provider.providerId.wireValue)
        if (!keyId.isNullOrEmpty()) {
            body.put("key_id", keyId)
        }
        val resp = config.transport.send(
            TransportRequest(
                method = "POST",
                url = "$baseUrl/v1/challenges",
                headers = mapOf("Content-Type" to "application/json"),
                body = body.toString().toByteArray(Charsets.UTF_8),
            )
        )
        throwIfHttpError(resp)
        val obj = JSONObject(String(resp.body, Charsets.UTF_8))
        return ChallengeResponse(
            challengeId = obj.getString("challenge_id"),
            nonce = obj.getString("nonce"),
            issuedAt = obj.getLong("issued_at"),
            expiresAt = obj.getLong("expires_at"),
        )
    }

    private fun buildModeAHeaders(
        keyId: String?,
        ch: ChallengeResponse,
        ts: String,
        proof: String,
        bindAuthorization: Boolean,
    ): Map<String, String> {
        val map = linkedMapOf(
            "X-Attest-Version" to "1",
            "X-Attest-Mode" to "proof",
            "X-Attest-Provider" to config.provider.providerId.wireValue,
            "X-Attest-Challenge-Id" to ch.challengeId,
            "X-Attest-Nonce" to ch.nonce,
            "X-Attest-Timestamp" to ts,
            "X-Attest-Proof" to proof,
        )
        if (!keyId.isNullOrEmpty()) {
            map["X-Attest-Key-Id"] = keyId
        }
        if (config.provider.providerId == AttestProviderId.ANDROID_PLAY_INTEGRITY) {
            map["X-Attest-App-Id"] = config.appId
        }
        if (bindAuthorization) {
            map["X-Attest-Auth-Bound"] = "1"
        }
        return map
    }

    private fun throwIfHttpError(resp: TransportResponse) {
        if (resp.statusCode in 200..299) return
        val errCode = resp.header("X-Attest-Error")
        val remediation = resp.header("X-Attest-Remediation")
        val corrId = resp.header("X-Attest-Correlation-Id")
        val retryAfter = resp.header("Retry-After")?.toIntOrNull()
        if (resp.statusCode == 401 && errCode == "REATTEST_REQUIRED") {
            throw AttestException.ReattestRequired(remediation, retryAfter)
        }
        throw AttestException.ServerError(
            statusCode = resp.statusCode,
            errorCode = errCode,
            remediationHint = remediation,
            correlationId = corrId,
            message = String(resp.body, Charsets.UTF_8).ifEmpty { "HTTP ${resp.statusCode}" },
        )
    }

    private fun parseAttestResponse(json: String): AttestResponse {
        val obj = JSONObject(json)
        return AttestResponse(
            keyId = obj.optString("key_id").ifEmpty { null },
            verdict = parseVerdict(obj.getJSONObject("verdict")),
            sessionToken = obj.optString("session_token").ifEmpty { null },
            sessionExpiresAt = if (obj.has("session_expires_at")) obj.getLong("session_expires_at") else null,
        )
    }

    private fun parseSessionResponse(json: String): SessionResponse {
        val obj = JSONObject(json)
        return SessionResponse(
            sessionToken = obj.getString("session_token"),
            sessionExpiresAt = obj.getLong("session_expires_at"),
            verdict = parseVerdict(obj.getJSONObject("verdict")),
        )
    }

    private fun parseVerdict(obj: JSONObject): TrustVerdict {
        val reasonsArr: JSONArray? = obj.optJSONArray("reason_codes")
        val reasons = buildList {
            if (reasonsArr != null) {
                for (i in 0 until reasonsArr.length()) {
                    add(reasonsArr.getString(i))
                }
            }
        }
        return TrustVerdict(
            tier = TrustTier.fromWire(obj.getString("tier")),
            provider = obj.optString("provider", ""),
            environment = obj.optString("environment", ""),
            keyId = obj.optString("key_id").ifEmpty { null },
            appId = obj.optString("app_id").ifEmpty { null },
            hardwareBacked = obj.optBoolean("hardware_backed", false),
            reasonCodes = reasons,
            actionHint = obj.optString("action_hint", ""),
            remediationHint = obj.optString("remediation_hint").ifEmpty { null },
            enforced = if (obj.has("enforced")) obj.getBoolean("enforced") else null,
            correlationId = obj.optString("correlation_id").ifEmpty { null },
        )
    }
}
