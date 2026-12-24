package dev.attestkit.okhttp

import dev.attestkit.core.AttestException
import dev.attestkit.core.AttestKit
import dev.attestkit.core.CanonicalSigning
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okio.Buffer

enum class RouteAttestMode {
    PROOF,
    SESSION,
    NONE,
}

data class RouteRule(
    val mode: RouteAttestMode,
    val bindAuthorization: Boolean = false,
)

/**
 * OkHttp Application Interceptor attaching AttestKit Mode A (per-request proof) or Mode B
 * (stateless ES256 session JWT) headers.
 *
 * **Required interceptor ordering:**
 * 1. User OAuth / token-refresh interceptor MUST run **outside** (before) [AttestKitInterceptor].
 *    Do NOT use `OkHttpClient.Builder.authenticator(...)` on Mode A routes, because OkHttp's
 *    Authenticator retries the same signed request with an already-consumed single-use challenge.
 * 2. Request-body gzip compression MUST run **before** [AttestKitInterceptor] so client and server
 *    hash identical post-encoding wire bytes.
 * 3. One-shot streaming bodies (`RequestBody.isOneShot() == true`) and payloads exceeding
 *    `kit.maxBodyBytes` are rejected cleanly before buffering.
 */
class AttestKitInterceptor(
    private val kit: AttestKit,
    private val routeSelector: (Request) -> RouteRule,
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        // Never intercept control-plane endpoints.
        val encPath = original.url.encodedPath
        if (encPath == "/v1/challenges" || encPath == "/v1/attest" || encPath == "/v1/sessions" || encPath == "/.well-known/jwks.json") {
            return chain.proceed(original)
        }

        val rule = routeSelector(original)
        return when (rule.mode) {
            RouteAttestMode.NONE -> chain.proceed(original)
            RouteAttestMode.SESSION -> handleModeB(chain, original)
            RouteAttestMode.PROOF -> handleModeA(chain, original, rule.bindAuthorization)
        }
    }

    private fun handleModeB(chain: Interceptor.Chain, original: Request): Response {
        val token = runBlocking { kit.sessionToken() }
        val signed = original.newBuilder()
            .header("X-Attest-Version", "1")
            .header("X-Attest-Mode", "session")
            .header("X-Attest-Session", token)
            .build()
        return chain.proceed(signed)
    }

    private fun handleModeA(chain: Interceptor.Chain, original: Request, bindAuthorization: Boolean): Response {
        val (replayableReq, rawBody) = snapshotBody(original, kit.maxBodyBytes)

        val (signedReq, usedKeyId) = runBlocking {
            attachModeAHeaders(replayableReq, rawBody, bindAuthorization)
        }
        val firstResp = chain.proceed(signedReq)

        if (firstResp.code == 401 && firstResp.header("X-Attest-Error") == "REATTEST_REQUIRED") {
            val retryAfter = firstResp.header("Retry-After")?.toLongOrNull() ?: 0L
            firstResp.close()
            val retriedReq = runBlocking {
                if (retryAfter in 1..10) {
                    delay(retryAfter * 1_000L)
                }
                kit.reAttestIfNeeded(failedKeyId = usedKeyId)
                attachModeAHeaders(replayableReq, rawBody, bindAuthorization).first
            }
            return chain.proceed(retriedReq)
        }
        return firstResp
    }

    private suspend fun attachModeAHeaders(
        req: Request,
        rawBody: ByteArray,
        bindAuthorization: Boolean,
    ): Pair<Request, String?> {
        val url = req.url
        val host = CanonicalSigning.normalizeHost("${url.host}:${url.port}")
        val rawPathAndQuery = buildString {
            append(url.encodedPath)
            val eq = url.encodedQuery
            if (eq != null) {
                append('?')
                append(eq)
            } else if (url.toString().substringBefore('#').endsWith('?')) {
                append('?')
            }
        }
        val contentType = req.header("Content-Type") ?: req.body?.contentType()?.toString() ?: ""
        val auth = req.header("Authorization") ?: ""

        val res = kit.signHeaders(
            method = req.method,
            host = host,
            rawPathAndQuery = rawPathAndQuery,
            contentType = contentType,
            rawBody = rawBody,
            authorization = auth,
            bindAuthorization = bindAuthorization,
        )
        val builder = req.newBuilder()
        for ((k, v) in res.headers) {
            builder.header(k, v)
        }
        return builder.build() to res.usedKeyId
    }

    private fun snapshotBody(req: Request, maxBodyBytes: Int): Pair<Request, ByteArray> {
        val body = req.body ?: return req to ByteArray(0)
        if (body.isOneShot()) {
            throw AttestException.StreamingBodyUnsupported()
        }
        val declaredLen = body.contentLength()
        if (declaredLen > maxBodyBytes) {
            throw AttestException.PayloadTooLarge(maxBodyBytes)
        }
        val buf = Buffer()
        body.writeTo(buf)
        if (buf.size > maxBodyBytes) {
            throw AttestException.PayloadTooLarge(maxBodyBytes)
        }
        val rawBytes = buf.readByteArray()
        val replayableBody = rawBytes.toRequestBody(body.contentType())
        val cloned = req.newBuilder().method(req.method, replayableBody).build()
        return cloned to rawBytes
    }
}
