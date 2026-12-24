package dev.attestkit.okhttp

import dev.attestkit.core.AttestConfig
import dev.attestkit.core.AttestException
import dev.attestkit.core.AttestKit
import dev.attestkit.testing.MockAttestationProvider
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okio.BufferedSink
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull

class AttestKitOkHttpTest {

    @Test
    fun `Mode A signs request, recovers once on REATTEST_REQUIRED, and guards one-shot and oversized bodies`() {
        val server = MockWebServer()
        val chCount = AtomicInteger(0)
        val transferCalls = AtomicInteger(0)

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path ?: ""
                return when {
                    path == "/v1/challenges" -> {
                        val n = chCount.incrementAndGet()
                        val now = System.currentTimeMillis() / 1000L
                        MockResponse().setResponseCode(200).setBody(
                            JSONObject()
                                .put("challenge_id", "v1.ch$n.hmac")
                                .put("nonce", "nonce-$n-abcdefghijklmnopqrstuvwxyz123456")
                                .put("issued_at", now)
                                .put("expires_at", now + 120)
                                .toString()
                        )
                    }
                    path == "/v1/attest" -> {
                        val body = JSONObject(request.body.readUtf8())
                        val keyId = body.getJSONObject("evidence").getString("key_id")
                        val now = System.currentTimeMillis() / 1000L
                        MockResponse().setResponseCode(200).setBody(
                            JSONObject()
                                .put("key_id", keyId)
                                .put("session_token", "session-$keyId")
                                .put("session_expires_at", now + 900)
                                .put(
                                    "verdict",
                                    JSONObject()
                                        .put("tier", "VERIFIED")
                                        .put("provider", "mock")
                                        .put("environment", "mock")
                                        .put("key_id", keyId)
                                        .put("hardware_backed", false)
                                        .put("reason_codes", org.json.JSONArray(listOf("MOCK_PROVIDER")))
                                        .put("action_hint", "ALLOW")
                                )
                                .toString()
                        )
                    }
                    path.startsWith("/v1/transfers/") -> {
                        val attempt = transferCalls.incrementAndGet()
                        assertEquals("""{"amount":500}""", request.body.readUtf8())
                        assertEquals("proof", request.getHeader("X-Attest-Mode"))
                        assertEquals("1", request.getHeader("X-Attest-Auth-Bound"))
                        assertNotNull(request.getHeader("X-Attest-Proof"))
                        if (attempt == 1) {
                            MockResponse()
                                .setResponseCode(401)
                                .addHeader("X-Attest-Error", "REATTEST_REQUIRED")
                                .setBody("""{"error":"REATTEST_REQUIRED"}""")
                        } else {
                            MockResponse().setResponseCode(200).setBody("""{"status":"ok"}""")
                        }
                    }
                    path == "/v1/feed" -> {
                        assertEquals("session", request.getHeader("X-Attest-Mode"))
                        assertNotNull(request.getHeader("X-Attest-Session"))
                        MockResponse().setResponseCode(200).setBody("""{"items":[]}""")
                    }
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }
        server.start()

        try {
            val baseUrl = server.url("/").toString().trimEnd('/')
            val mockProvider = MockAttestationProvider()

            // Pass a shared base OkHttpClient to verify OkHttpTransport strips AttestKitInterceptor (no recursion).
            val baseClient = OkHttpClient()
            val kit = AttestKit(
                AttestConfig(
                    baseUrl = baseUrl,
                    appId = "com.example.wallet",
                    provider = mockProvider,
                    transport = OkHttpTransport(baseClient),
                    maxBodyBytes = 64,
                )
            )
            val interceptor = AttestKitInterceptor(kit) { req ->
                when {
                    req.url.encodedPath.startsWith("/v1/transfers/") -> RouteRule(RouteAttestMode.PROOF, bindAuthorization = true)
                    req.url.encodedPath == "/v1/feed" -> RouteRule(RouteAttestMode.SESSION)
                    else -> RouteRule(RouteAttestMode.NONE)
                }
            }
            val client = baseClient.newBuilder().addInterceptor(interceptor).build()

            // 1. Mode A transfer: first attempt receives 401 REATTEST_REQUIRED -> auto re-attests once -> retry succeeds 200.
            val transferReq = Request.Builder()
                .url("$baseUrl/v1/transfers/tx-1?c=BRL")
                .header("Authorization", "Bearer user-jwt")
                .post("""{"amount":500}""".toRequestBody("application/json".toMediaType()))
                .build()
            client.newCall(transferReq).execute().use { resp ->
                assertEquals(200, resp.code)
            }
            assertEquals(2, transferCalls.get(), "should execute initial + 1 automatic retry")
            assertEquals(2, mockProvider.attestCallCount.get(), "should attest initially + 1 rotation on REATTEST_REQUIRED")

            // 2. Mode B session request succeeds.
            val feedReq = Request.Builder().url("$baseUrl/v1/feed").get().build()
            client.newCall(feedReq).execute().use { resp ->
                assertEquals(200, resp.code)
            }

            // 3. Oversized body rejected cleanly before network call.
            val bigReq = Request.Builder()
                .url("$baseUrl/v1/transfers/tx-big")
                .header("Authorization", "Bearer user-jwt")
                .post(ByteArray(128) { 0x41 }.toRequestBody("application/octet-stream".toMediaType()))
                .build()
            assertFailsWith<AttestException.PayloadTooLarge> {
                client.newCall(bigReq).execute()
            }

            // 4. One-shot streaming body rejected cleanly.
            val oneShotBody = object : RequestBody() {
                override fun contentType() = "application/octet-stream".toMediaType()
                override fun isOneShot() = true
                override fun writeTo(sink: BufferedSink) {
                    sink.writeUtf8("stream")
                }
            }
            val streamReq = Request.Builder()
                .url("$baseUrl/v1/transfers/tx-stream")
                .header("Authorization", "Bearer user-jwt")
                .post(oneShotBody)
                .build()
            assertFailsWith<AttestException.StreamingBodyUnsupported> {
                client.newCall(streamReq).execute()
            }

            // 5. Stampede protection: 5 concurrent reAttestIfNeeded(failedKeyId) calls rotate ONLY ONCE.
            val beforeKey = kit.activeKeyId()!!
            val beforeAttests = mockProvider.attestCallCount.get()
            runTest {
                val results = (1..5).map {
                    async { kit.reAttestIfNeeded(failedKeyId = beforeKey) }
                }.awaitAll()
                assertEquals(1, results.toSet().size)
                assertNotEquals(beforeKey, results.first())
                assertEquals(beforeAttests + 1, mockProvider.attestCallCount.get())
            }
        } finally {
            server.shutdown()
        }
    }
}
