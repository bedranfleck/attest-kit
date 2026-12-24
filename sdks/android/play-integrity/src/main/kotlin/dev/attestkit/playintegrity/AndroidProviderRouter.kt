package dev.attestkit.playintegrity

import dev.attestkit.core.AttestException
import dev.attestkit.core.AttestProviderId
import dev.attestkit.core.AttestationProvider
import dev.attestkit.core.ProviderAttestOutput
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Explicit Android attestation routing strategy.
 *
 * Note for GrapheneOS / custom ROM support:
 * Using [PREFER_KEY_ATTESTATION] avoids downgrading GrapheneOS users with Sandboxed Google Play
 * (where Play Integrity may fail while direct Android Hardware Key Attestation + verifiedBootKey
 * allowlist yields VERIFIED).
 */
enum class AndroidProviderStrategy {
    PLAY_INTEGRITY_ONLY,
    KEY_ATTESTATION_ONLY,
    PREFER_PLAY_INTEGRITY,
    PREFER_KEY_ATTESTATION,
}

/**
 * Explicit provider router selecting between Play Integrity Standard and direct Android
 * Hardware Key Attestation with transparent fallback ONLY on UnsupportedPlatform errors.
 */
class AndroidProviderRouter(
    private val strategy: AndroidProviderStrategy,
    private val playIntegrity: AttestationProvider?,
    private val keyAttestation: AttestationProvider?,
) : AttestationProvider {

    private val mutex = Mutex()
    @Volatile private var selected: AttestationProvider? = null

    override val providerId: AttestProviderId
        get() = selected?.providerId ?: primaryProvider().providerId

    override suspend fun prepare() {
        mutex.withLock {
            if (selected != null) return
            val primary = primaryProvider()
            val fallback = fallbackProvider()
            try {
                primary.prepare()
                selected = primary
            } catch (e: AttestException.UnsupportedPlatform) {
                if (fallback != null) {
                    fallback.prepare()
                    selected = fallback
                } else {
                    throw e
                }
            }
        }
    }

    override suspend fun loadExistingKeyId(): String? = activeProvider().loadExistingKeyId()

    override suspend fun attest(clientDataHash: ByteArray): ProviderAttestOutput =
        activeProvider().attest(clientDataHash)

    override suspend fun generateProof(
        keyId: String?,
        canonicalString: String,
        requestHash: ByteArray,
    ): String = activeProvider().generateProof(keyId, canonicalString, requestHash)

    override suspend fun invalidateKey(keyId: String?) = activeProvider().invalidateKey(keyId)

    private suspend fun activeProvider(): AttestationProvider {
        selected?.let { return it }
        prepare()
        return selected ?: primaryProvider()
    }

    private fun primaryProvider(): AttestationProvider = when (strategy) {
        AndroidProviderStrategy.PLAY_INTEGRITY_ONLY,
        AndroidProviderStrategy.PREFER_PLAY_INTEGRITY,
        -> requireNotNull(playIntegrity) { "playIntegrity provider required for $strategy" }

        AndroidProviderStrategy.KEY_ATTESTATION_ONLY,
        AndroidProviderStrategy.PREFER_KEY_ATTESTATION,
        -> requireNotNull(keyAttestation) { "keyAttestation provider required for $strategy" }
    }

    private fun fallbackProvider(): AttestationProvider? = when (strategy) {
        AndroidProviderStrategy.PREFER_PLAY_INTEGRITY -> keyAttestation
        AndroidProviderStrategy.PREFER_KEY_ATTESTATION -> playIntegrity
        AndroidProviderStrategy.PLAY_INTEGRITY_ONLY,
        AndroidProviderStrategy.KEY_ATTESTATION_ONLY,
        -> null
    }
}
