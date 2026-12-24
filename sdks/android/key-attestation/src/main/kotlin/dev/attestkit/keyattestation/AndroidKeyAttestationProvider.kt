package dev.attestkit.keyattestation

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import dev.attestkit.core.AttestException
import dev.attestkit.core.AttestProviderId
import dev.attestkit.core.AttestationProvider
import dev.attestkit.core.Base64URL
import dev.attestkit.core.CanonicalSigning
import dev.attestkit.core.ProviderAttestOutput
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Direct Android Hardware Key Attestation provider (Android API 24+, auto-upgrading to StrongBox
 * on API 28+ with graceful TEE fallback). Requires ZERO Google Play Services — works cleanly on
 * GrapheneOS, AOSP enterprise fleets, and GMS devices alike.
 *
 * Production safeguards built in:
 * - Attempts StrongBox on API 28+, catching StrongBoxUnavailableException, ProviderException,
 *   and GeneralSecurityException and caching TEE fallback per Build.FINGERPRINT.
 * - Serializes all AndroidKeyStore operations behind a Kotlin Mutex with a bounded 2-second
 *   timeout to prevent Samsung/Xiaomi StrongBox I2C/SPI TOO_MANY_OPERATIONS stalls.
 * - Handles KeyPermanentlyInvalidatedException / InvalidKeyException via AttestException.InvalidKey.
 * - Signs Mode A canonical strings with SHA256withECDSA emitting strict ASN.1 DER.
 */
class AndroidKeyAttestationProvider(
    context: Context,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
    private val hardwareTimeoutMs: Long = DEFAULT_HARDWARE_TIMEOUT_MS,
) : AttestationProvider {

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_KEY_ALIAS = "dev.attestkit.hw_signing_key"
        const val PREFS_NAME = "dev.attestkit.prefs"
        private const val KEY_STRONGBOX_FALLBACK_FP = "strongbox_fallback_fingerprint"
        private const val KEY_ACTIVE_KEY_ID = "hw_active_key_id"
        private const val DEFAULT_HARDWARE_TIMEOUT_MS = 2_000L
    }

    override val providerId: AttestProviderId = AttestProviderId.ANDROID_KEY_ATTESTATION

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val keystoreMutex = Mutex()

    override suspend fun prepare() {
        // Verify AndroidKeyStore is reachable without generating a key yet.
        withContext(Dispatchers.IO) {
            try {
                KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            } catch (e: Exception) {
                throw AttestException.UnsupportedPlatform("AndroidKeyStore unavailable: ${e.message}")
            }
        }
    }

    override suspend fun loadExistingKeyId(): String? = withContext(Dispatchers.IO) {
        keystoreMutex.withLock {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (!ks.containsAlias(keyAlias)) {
                prefs.edit().remove(KEY_ACTIVE_KEY_ID).apply()
                return@withLock null
            }
            val cert = ks.getCertificate(keyAlias) ?: return@withLock null
            val spkiHash = CanonicalSigning.sha256(cert.publicKey.encoded)
            val keyId = Base64URL.encodeNoPad(spkiHash)
            prefs.edit().putString(KEY_ACTIVE_KEY_ID, keyId).apply()
            keyId
        }
    }

    override suspend fun attest(clientDataHash: ByteArray): ProviderAttestOutput = withContext(Dispatchers.IO) {
        keystoreMutex.withLock {
            try {
                withTimeout(hardwareTimeoutMs) {
                    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                    if (ks.containsAlias(keyAlias)) {
                        ks.deleteEntry(keyAlias)
                    }

                    val tryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && !isStrongBoxDisabledForBuild()
                    if (tryStrongBox) {
                        try {
                            generateKeyPair(clientDataHash, useStrongBox = true)
                        } catch (e: Exception) {
                            // Catch StrongBoxUnavailableException, ProviderException, and OEM GeneralSecurityException.
                            if (isStrongBoxFailure(e)) {
                                markStrongBoxFallbackForBuild()
                                generateKeyPair(clientDataHash, useStrongBox = false)
                            } else {
                                throw e
                            }
                        }
                    } else {
                        generateKeyPair(clientDataHash, useStrongBox = false)
                    }

                    val chain = ks.getCertificateChain(keyAlias)
                        ?: throw AttestException.UnsupportedPlatform("AndroidKeyStore did not return an attestation certificate chain")
                    if (chain.size < 2) {
                        throw AttestException.UnsupportedPlatform("Attestation chain length ${chain.size} < 2")
                    }

                    val leafSpkiHash = CanonicalSigning.sha256(chain[0].publicKey.encoded)
                    val keyId = Base64URL.encodeNoPad(leafSpkiHash)
                    prefs.edit().putString(KEY_ACTIVE_KEY_ID, keyId).apply()

                    val certChainJson = JSONArray()
                    for (cert in chain) {
                        certChainJson.put(Base64URL.encodeStd(cert.encoded))
                    }
                    val evidence = JSONObject()
                        .put("key_id", keyId)
                        .put("cert_chain", certChainJson)
                        .toString()

                    ProviderAttestOutput(
                        providerId = providerId,
                        keyId = keyId,
                        evidenceJson = evidence,
                    )
                }
            } catch (e: TimeoutCancellationException) {
                // StrongBox I2C stall — mark fallback for future keygen and surface transient error.
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    markStrongBoxFallbackForBuild()
                }
                throw AttestException.TransientHardwareError("AndroidKeyStore key generation timed out after ${hardwareTimeoutMs}ms", e)
            } catch (e: AttestException) {
                throw e
            } catch (e: Exception) {
                throw AttestException.TransientHardwareError("AndroidKeyStore attestation failed: ${e.message}", e)
            }
        }
    }

    override suspend fun generateProof(
        keyId: String?,
        canonicalString: String,
        requestHash: ByteArray,
    ): String = withContext(Dispatchers.IO) {
        keystoreMutex.withLock {
            try {
                withTimeout(hardwareTimeoutMs) {
                    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                    val privateKey = ks.getKey(keyAlias, null) as? PrivateKey
                        ?: throw AttestException.InvalidKey("AndroidKeyStore key alias $keyAlias not found")

                    // Hardware hashes UTF8(canonicalString) once internally via SHA256withECDSA
                    // and returns strict ASN.1 DER bytes.
                    val sig = Signature.getInstance("SHA256withECDSA")
                    sig.initSign(privateKey)
                    sig.update(canonicalString.toByteArray(Charsets.UTF_8))
                    val derBytes = sig.sign()
                    Base64URL.encodeNoPad(derBytes)
                }
            } catch (e: KeyPermanentlyInvalidatedException) {
                throw AttestException.InvalidKey("Hardware key permanently invalidated (e.g. OTA/biometric reset)", e)
            } catch (e: InvalidKeyException) {
                throw AttestException.InvalidKey("Hardware key invalid", e)
            } catch (e: TimeoutCancellationException) {
                throw AttestException.TransientHardwareError("AndroidKeyStore signing timed out", e)
            } catch (e: AttestException) {
                throw e
            } catch (e: Exception) {
                throw AttestException.TransientHardwareError("AndroidKeyStore signing failed: ${e.message}", e)
            }
        }
    }

    override suspend fun invalidateKey(keyId: String?) {
        withContext(Dispatchers.IO) {
            keystoreMutex.withLock {
                try {
                    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                    if (ks.containsAlias(keyAlias)) {
                        ks.deleteEntry(keyAlias)
                    }
                } catch (_: Exception) {
                    // Best-effort local cleanup.
                } finally {
                    prefs.edit().remove(KEY_ACTIVE_KEY_ID).apply()
                }
            }
        }
    }

    private fun generateKeyPair(attestationChallenge: ByteArray, useStrongBox: Boolean) {
        val builder = KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(attestationChallenge)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    private fun isStrongBoxFailure(e: Exception): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) {
            return true
        }
        return e is ProviderException || e is GeneralSecurityException
    }

    private fun isStrongBoxDisabledForBuild(): Boolean =
        prefs.getString(KEY_STRONGBOX_FALLBACK_FP, null) == Build.FINGERPRINT

    private fun markStrongBoxFallbackForBuild() {
        prefs.edit().putString(KEY_STRONGBOX_FALLBACK_FP, Build.FINGERPRINT).apply()
    }
}
