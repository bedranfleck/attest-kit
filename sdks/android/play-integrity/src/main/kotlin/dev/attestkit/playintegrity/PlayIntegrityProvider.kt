package dev.attestkit.playintegrity

import android.app.Activity
import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager
import com.google.android.play.core.integrity.model.IntegrityDialogTypeCode
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import dev.attestkit.core.AttestException
import dev.attestkit.core.AttestProviderId
import dev.attestkit.core.AttestationProvider
import dev.attestkit.core.Base64URL
import dev.attestkit.core.ProviderAttestOutput
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.tasks.await
import org.json.JSONObject

/**
 * Android Play Integrity Standard API provider.
 *
 * - Warms up StandardIntegrityTokenProvider via [prepare] (call off cold-start TTID).
 * - Automatically re-prepares when Play invalidates the token provider (error code -19).
 * - Retains the most recent [StandardIntegrityManager.StandardIntegrityToken] briefly in memory
 *   so host UI layers can invoke [launchRemediation] when the server emits `X-Attest-Remediation`.
 */
class PlayIntegrityProvider(
    context: Context,
    private val cloudProjectNumber: Long,
) : AttestationProvider {

    override val providerId: AttestProviderId = AttestProviderId.ANDROID_PLAY_INTEGRITY

    private val manager: StandardIntegrityManager =
        IntegrityManagerFactory.createStandard(context.applicationContext)
    private val prepareMutex = Mutex()

    @Volatile private var tokenProvider: StandardIntegrityManager.StandardIntegrityTokenProvider? = null
    @Volatile private var latestToken: StandardIntegrityManager.StandardIntegrityToken? = null

    override suspend fun prepare() {
        prepareMutex.withLock {
            if (tokenProvider != null) return
            tokenProvider = prepareInternal()
        }
    }

    override suspend fun loadExistingKeyId(): String? = null

    override suspend fun attest(clientDataHash: ByteArray): ProviderAttestOutput {
        val requestHash = Base64URL.encodeNoPad(clientDataHash)
        val tokenStr = requestToken(requestHash)
        val evidence = JSONObject()
            .put("integrity_token", tokenStr)
            .toString()
        return ProviderAttestOutput(
            providerId = providerId,
            keyId = null,
            evidenceJson = evidence,
        )
    }

    override suspend fun generateProof(
        keyId: String?,
        canonicalString: String,
        requestHash: ByteArray,
    ): String {
        val requestHashB64 = Base64URL.encodeNoPad(requestHash)
        return requestToken(requestHashB64)
    }

    override suspend fun invalidateKey(keyId: String?) {
        prepareMutex.withLock {
            tokenProvider = null
            latestToken = null
        }
    }

    /**
     * Triggers the official Google Play remediation dialog using the most recent in-memory
     * StandardIntegrityToken when the backend returns an `X-Attest-Remediation` header.
     *
     * Returns true if a dialog was launched, or false if no token/matching dialog type is available.
     */
    suspend fun launchRemediation(activity: Activity, remediationHint: String): Boolean {
        val tok = latestToken ?: return false
        val dialogCode = when (remediationHint) {
            "PLAY_GET_LICENSED" -> IntegrityDialogTypeCode.GET_LICENSED
            "PLAY_CLOSE_ACCESS_RISK" -> IntegrityDialogTypeCode.CLOSE_UNKNOWN_ACCESS_RISK
            "PLAY_GET_INTEGRITY", "PLAY_GET_STRONG_INTEGRITY" -> IntegrityDialogTypeCode.GET_LICENSED
            else -> return false
        }
        tok.showDialog(activity, dialogCode).await()
        return true
    }

    private suspend fun requestToken(requestHashB64: String): String {
        val provider = getOrPrepareProvider()
        return try {
            val tok = provider.request(
                StandardIntegrityManager.StandardIntegrityTokenRequest.builder()
                    .setRequestHash(requestHashB64)
                    .build()
            ).await()
            latestToken = tok
            tok.token()
        } catch (e: StandardIntegrityException) {
            if (e.errorCode == StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID) {
                // Provider expired (-19): transparently re-prepare once and retry.
                val refreshed = prepareMutex.withLock {
                    tokenProvider = prepareInternal()
                    tokenProvider!!
                }
                val tok = refreshed.request(
                    StandardIntegrityManager.StandardIntegrityTokenRequest.builder()
                        .setRequestHash(requestHashB64)
                        .build()
                ).await()
                latestToken = tok
                tok.token()
            } else {
                throw mapPlayError(e)
            }
        } catch (e: Exception) {
            throw AttestException.TransientHardwareError("Play Integrity request failed: ${e.message}", e)
        }
    }

    private suspend fun getOrPrepareProvider(): StandardIntegrityManager.StandardIntegrityTokenProvider {
        tokenProvider?.let { return it }
        return prepareMutex.withLock {
            tokenProvider?.let { return@withLock it }
            val prepared = prepareInternal()
            tokenProvider = prepared
            prepared
        }
    }

    private suspend fun prepareInternal(): StandardIntegrityManager.StandardIntegrityTokenProvider {
        return try {
            manager.prepareIntegrityToken(
                StandardIntegrityManager.PrepareIntegrityTokenRequest.builder()
                    .setCloudProjectNumber(cloudProjectNumber)
                    .build()
            ).await()
        } catch (e: StandardIntegrityException) {
            throw mapPlayError(e)
        } catch (e: Exception) {
            throw AttestException.TransientHardwareError("Play Integrity prepare failed: ${e.message}", e)
        }
    }

    private fun mapPlayError(e: StandardIntegrityException): AttestException {
        return when (e.errorCode) {
            StandardIntegrityErrorCode.PLAY_STORE_NOT_FOUND,
            StandardIntegrityErrorCode.PLAY_SERVICES_NOT_FOUND,
            StandardIntegrityErrorCode.API_NOT_AVAILABLE,
            -> AttestException.UnsupportedPlatform("Play Integrity unavailable (code=${e.errorCode})")
            else -> AttestException.TransientHardwareError("Play Integrity error code=${e.errorCode}: ${e.message}", e)
        }
    }
}
