package dev.attestkit.core

import java.security.MessageDigest

/**
 * Normative AttestKit v1 canonical signing implementation matching spec/canonical-signing.md.
 */
object CanonicalSigning {
    const val VERSION_PREFIX = "attestkit-v1"
    const val ATTEST_PREFIX = "attestkit-v1-attest"

    data class RequestInput(
        val method: String,
        val host: String,
        val rawPathAndQuery: String,
        val contentType: String = "",
        val rawBody: ByteArray = ByteArray(0),
        val authorization: String = "",
        val bindAuthorization: Boolean = false,
        val challengeId: String,
        val nonce: String,
        val timestamp: String = "",
        val provider: String,
        val keyId: String = "",
    )

    data class Output(
        val canonicalString: String,
        val bodySha256Hex: String,
        val authSha256Hex: String,
        val requestHash: ByteArray,
    ) {
        val requestHashHex: String get() = hexLower(requestHash)
        val requestHashBase64Url: String get() = Base64URL.encodeNoPad(requestHash)
    }

    /**
     * Computes SHA256("attestkit-v1-attest\n" + nonceB64URL) as 32 raw bytes.
     */
    fun attestClientDataHash(nonce: String): ByteArray {
        if (nonce.isEmpty()) {
            throw AttestException.InvalidInput("nonce is required")
        }
        if (hasForbiddenControl(nonce)) {
            throw AttestException.InvalidInput("nonce contains forbidden control character")
        }
        return sha256("$ATTEST_PREFIX\n$nonce".toByteArray(Charsets.UTF_8))
    }

    /**
     * Builds the exact 12-line AttestKit v1 canonical signing string and SHA-256 request hash.
     */
    fun build(input: RequestInput): Output {
        val method = input.method.trim().uppercase()
        val host = normalizeHost(input.host)
        val rawUri = input.rawPathAndQuery
        val mediaType = input.contentType.trim().lowercase()

        if (method.isEmpty()) throw AttestException.InvalidInput("method is required")
        if (host.isEmpty()) throw AttestException.InvalidInput("host is required")
        if (!rawUri.startsWith("/")) throw AttestException.InvalidInput("rawPathAndQuery must start with '/'")
        if (input.challengeId.isEmpty()) throw AttestException.InvalidInput("challengeId is required")
        if (input.nonce.isEmpty()) throw AttestException.InvalidInput("nonce is required")
        if (input.provider.isEmpty()) throw AttestException.InvalidInput("provider is required")

        val checkFields = listOf(
            "method" to method,
            "host" to host,
            "rawPathAndQuery" to rawUri,
            "contentType" to mediaType,
            "challengeId" to input.challengeId,
            "nonce" to input.nonce,
            "timestamp" to input.timestamp,
            "provider" to input.provider,
            "keyId" to input.keyId,
        )
        for ((name, value) in checkFields) {
            if (hasForbiddenControl(value)) {
                throw AttestException.InvalidInput("$name contains forbidden control character")
            }
        }

        val bodyHex = hexLower(sha256(input.rawBody))
        val authHex = if (input.bindAuthorization) {
            if (input.authorization.isEmpty()) {
                throw AttestException.InvalidInput("authorization required when bindAuthorization=true")
            }
            if (hasForbiddenControl(input.authorization)) {
                throw AttestException.InvalidInput("authorization contains forbidden control character")
            }
            hexLower(sha256(input.authorization.toByteArray(Charsets.UTF_8)))
        } else {
            ""
        }

        val canonicalString = listOf(
            VERSION_PREFIX,
            method,
            host,
            rawUri,
            mediaType,
            bodyHex,
            authHex,
            input.challengeId,
            input.nonce,
            input.timestamp,
            input.provider,
            input.keyId,
        ).joinToString("\n")

        val reqHash = sha256(canonicalString.toByteArray(Charsets.UTF_8))
        return Output(
            canonicalString = canonicalString,
            bodySha256Hex = bodyHex,
            authSha256Hex = authHex,
            requestHash = reqHash,
        )
    }

    /** Lowercases host and strips default HTTP/HTTPS ports (:80, :443). */
    fun normalizeHost(host: String): String {
        val h = host.trim().lowercase()
        return when {
            h.endsWith(":443") -> h.dropLast(4)
            h.endsWith(":80") -> h.dropLast(3)
            else -> h
        }
    }

    fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    fun hexLower(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private fun hasForbiddenControl(s: String): Boolean =
        s.any { it == '\r' || it == '\n' || it == '\u0000' }
}

/**
 * Pure Kotlin RFC 4648 Base64 / unpadded Base64URL codec.
 * Avoids java.util.Base64 (API 26+) so AttestKitCore runs cleanly on Android API 24+ without desugaring.
 */
object Base64URL {
    private const val URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    private const val STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    fun encodeNoPad(bytes: ByteArray): String = encode(bytes, URL_ALPHABET, pad = false)

    fun encodeStd(bytes: ByteArray): String = encode(bytes, STD_ALPHABET, pad = true)

    fun decode(value: String): ByteArray {
        val clean = value.trim().replace('-', '+').replace('_', '/').trimEnd('=')
        val out = ByteArray((clean.length * 3) / 4)
        var outIdx = 0
        var i = 0
        while (i < clean.length) {
            val c0 = decodeChar(clean[i++])
            val c1 = if (i < clean.length) decodeChar(clean[i++]) else 0
            val c2 = if (i < clean.length) decodeChar(clean[i++]) else -1
            val c3 = if (i < clean.length) decodeChar(clean[i++]) else -1
            out[outIdx++] = ((c0 shl 2) or (c1 shr 4)).toByte()
            if (c2 >= 0 && outIdx < out.size) {
                out[outIdx++] = (((c1 and 0x0F) shl 4) or (c2 shr 2)).toByte()
            }
            if (c3 >= 0 && outIdx < out.size) {
                out[outIdx++] = (((c2 and 0x03) shl 6) or c3).toByte()
            }
        }
        return out
    }

    private fun encode(bytes: ByteArray, alphabet: String, pad: Boolean): String {
        val sb = StringBuilder(((bytes.size + 2) / 3) * 4)
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i++].toInt() and 0xFF
            val hasB1 = i < bytes.size
            val b1 = if (hasB1) bytes[i++].toInt() and 0xFF else 0
            val hasB2 = i < bytes.size
            val b2 = if (hasB2) bytes[i++].toInt() and 0xFF else 0

            sb.append(alphabet[b0 shr 2])
            sb.append(alphabet[((b0 and 0x03) shl 4) or (b1 shr 4)])
            if (hasB1) {
                sb.append(alphabet[((b1 and 0x0F) shl 2) or (b2 shr 6)])
            } else if (pad) {
                sb.append('=')
            }
            if (hasB2) {
                sb.append(alphabet[b2 and 0x3F])
            } else if (pad) {
                sb.append('=')
            }
        }
        return sb.toString()
    }

    private fun decodeChar(c: Char): Int = when (c) {
        in 'A'..'Z' -> c - 'A'
        in 'a'..'z' -> c - 'a' + 26
        in '0'..'9' -> c - '0' + 52
        '+' -> 62
        '/' -> 63
        else -> throw AttestException.InvalidInput("illegal base64 character: $c")
    }
}
