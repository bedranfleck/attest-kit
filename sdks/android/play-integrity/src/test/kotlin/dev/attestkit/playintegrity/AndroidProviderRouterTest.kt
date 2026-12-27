package dev.attestkit.playintegrity

import dev.attestkit.core.AttestException
import dev.attestkit.core.AttestProviderId
import dev.attestkit.core.AttestationProvider
import dev.attestkit.core.ProviderAttestOutput
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

private class FakeProvider(
    override val providerId: AttestProviderId,
    private val prepareError: Throwable? = null,
    private val existingKeyId: String? = "key-1",
) : AttestationProvider {
    var prepareCalls = 0
    var attestCalls = 0
    var proofCalls = 0
    var invalidateCalls = 0

    override suspend fun prepare() {
        prepareCalls++
        prepareError?.let { throw it }
    }

    override suspend fun loadExistingKeyId(): String? = existingKeyId

    override suspend fun attest(clientDataHash: ByteArray): ProviderAttestOutput {
        attestCalls++
        return ProviderAttestOutput(
            providerId = providerId,
            keyId = existingKeyId,
            evidenceJson = """{"provider":"${providerId.wireValue}"}""",
        )
    }

    override suspend fun generateProof(
        keyId: String?,
        canonicalString: String,
        requestHash: ByteArray,
    ): String {
        proofCalls++
        return "proof-${providerId.wireValue}"
    }

    override suspend fun invalidateKey(keyId: String?) {
        invalidateCalls++
    }
}

class AndroidProviderRouterTest {

    @Test
    fun preferKeyAttestationSelectsKeyAttestationFirstForGrapheneOS() = runTest {
        val play = FakeProvider(AttestProviderId.ANDROID_PLAY_INTEGRITY)
        val keyAttest = FakeProvider(AttestProviderId.ANDROID_KEY_ATTESTATION, existingKeyId = "ak-1")
        val router = AndroidProviderRouter(
            strategy = AndroidProviderStrategy.PREFER_KEY_ATTESTATION,
            playIntegrity = play,
            keyAttestation = keyAttest,
        )

        router.prepare()
        assertEquals(AttestProviderId.ANDROID_KEY_ATTESTATION, router.providerId)
        assertEquals(1, keyAttest.prepareCalls)
        assertEquals(0, play.prepareCalls)
        assertEquals("ak-1", router.loadExistingKeyId())
        assertEquals("proof-android_key_attestation", router.generateProof("ak-1", "canon", ByteArray(32)))
        router.invalidateKey("ak-1")
        assertEquals(1, keyAttest.invalidateCalls)
    }

    @Test
    fun preferKeyAttestationFallsBackToPlayIntegrityOnlyOnUnsupportedPlatform() = runTest {
        val play = FakeProvider(AttestProviderId.ANDROID_PLAY_INTEGRITY, existingKeyId = null)
        val keyAttest = FakeProvider(
            AttestProviderId.ANDROID_KEY_ATTESTATION,
            prepareError = AttestException.UnsupportedPlatform("no hardware keystore"),
        )
        val router = AndroidProviderRouter(
            strategy = AndroidProviderStrategy.PREFER_KEY_ATTESTATION,
            playIntegrity = play,
            keyAttestation = keyAttest,
        )

        val proof = router.generateProof(null, "canon", ByteArray(32))
        assertEquals(AttestProviderId.ANDROID_PLAY_INTEGRITY, router.providerId)
        assertEquals("proof-android_play_integrity", proof)
        assertEquals(1, keyAttest.prepareCalls)
        assertEquals(1, play.prepareCalls)
    }

    @Test
    fun preferPlayIntegrityFallsBackToKeyAttestationOnNonGmsDevices() = runTest {
        val play = FakeProvider(
            AttestProviderId.ANDROID_PLAY_INTEGRITY,
            prepareError = AttestException.UnsupportedPlatform("GMS unavailable"),
        )
        val keyAttest = FakeProvider(AttestProviderId.ANDROID_KEY_ATTESTATION, existingKeyId = "ak-nongms")
        val router = AndroidProviderRouter(
            strategy = AndroidProviderStrategy.PREFER_PLAY_INTEGRITY,
            playIntegrity = play,
            keyAttestation = keyAttest,
        )

        val out = router.attest(ByteArray(32))
        assertEquals(AttestProviderId.ANDROID_KEY_ATTESTATION, router.providerId)
        assertEquals("ak-nongms", out.keyId)
        assertEquals(1, play.prepareCalls)
        assertEquals(1, keyAttest.prepareCalls)
        assertEquals(1, keyAttest.attestCalls)
    }

    @Test
    fun preferPlayIntegrityDoesNotFallbackOnTransientError() = runTest {
        val play = FakeProvider(
            AttestProviderId.ANDROID_PLAY_INTEGRITY,
            prepareError = AttestException.TransientHardwareError("network timeout"),
        )
        val keyAttest = FakeProvider(AttestProviderId.ANDROID_KEY_ATTESTATION)
        val router = AndroidProviderRouter(
            strategy = AndroidProviderStrategy.PREFER_PLAY_INTEGRITY,
            playIntegrity = play,
            keyAttestation = keyAttest,
        )

        assertFailsWith<AttestException.TransientHardwareError> {
            router.prepare()
        }
        assertEquals(0, keyAttest.prepareCalls)
    }

    @Test
    fun singleProviderStrategiesNeverFallback() = runTest {
        val playOnly = AndroidProviderRouter(
            strategy = AndroidProviderStrategy.PLAY_INTEGRITY_ONLY,
            playIntegrity = FakeProvider(
                AttestProviderId.ANDROID_PLAY_INTEGRITY,
                prepareError = AttestException.UnsupportedPlatform("no play"),
            ),
            keyAttestation = FakeProvider(AttestProviderId.ANDROID_KEY_ATTESTATION),
        )
        assertFailsWith<AttestException.UnsupportedPlatform> { playOnly.prepare() }

        val keyOnly = AndroidProviderRouter(
            strategy = AndroidProviderStrategy.KEY_ATTESTATION_ONLY,
            playIntegrity = FakeProvider(AttestProviderId.ANDROID_PLAY_INTEGRITY),
            keyAttestation = FakeProvider(
                AttestProviderId.ANDROID_KEY_ATTESTATION,
                prepareError = AttestException.UnsupportedPlatform("no tee"),
            ),
        )
        assertFailsWith<AttestException.UnsupportedPlatform> { keyOnly.prepare() }
    }
}
