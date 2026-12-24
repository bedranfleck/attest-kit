package dev.attestkit.okhttp

import dev.attestkit.core.AttestException
import dev.attestkit.core.AttestTransport
import dev.attestkit.core.TransportRequest
import dev.attestkit.core.TransportResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/**
 * Clean control-plane [AttestTransport] backed by OkHttp.
 *
 * Automatically strips any [AttestKitInterceptor] instances from the provided [OkHttpClient]
 * via [OkHttpClient.newBuilder] so control-plane calls (/v1/challenges, /v1/attest, /v1/sessions)
 * can NEVER trigger infinite recursion or dispatcher deadlocks.
 */
class OkHttpTransport(baseClient: OkHttpClient = OkHttpClient()) : AttestTransport {
    private val cleanClient: OkHttpClient = baseClient.newBuilder().apply {
        interceptors().removeAll { it is AttestKitInterceptor }
        networkInterceptors().removeAll { it is AttestKitInterceptor }
    }.build()

    override suspend fun send(request: TransportRequest): TransportResponse = withContext(Dispatchers.IO) {
        val builder = Request.Builder().url(request.url)
        for ((k, v) in request.headers) {
            builder.header(k, v)
        }
        val mediaType = request.headers.entries
            .firstOrNull { it.key.equals("Content-Type", ignoreCase = true) }
            ?.value?.toMediaTypeOrNull()

        val okBody = when (request.method.uppercase()) {
            "GET", "HEAD" -> null
            else -> request.body.toRequestBody(mediaType)
        }
        builder.method(request.method.uppercase(), okBody)

        try {
            cleanClient.newCall(builder.build()).execute().use { resp ->
                val respHeaders = linkedMapOf<String, String>()
                for (name in resp.headers.names()) {
                    resp.headers[name]?.let { respHeaders[name] = it }
                }
                TransportResponse(
                    statusCode = resp.code,
                    headers = respHeaders,
                    body = resp.body?.bytes() ?: ByteArray(0),
                )
            }
        } catch (e: Exception) {
            throw AttestException.NetworkError("OkHttp control-plane call failed: ${e.message}", e)
        }
    }
}
