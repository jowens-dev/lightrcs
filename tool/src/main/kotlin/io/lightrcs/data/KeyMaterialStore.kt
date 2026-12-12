package io.lightrcs.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.Keep
import io.lightrcs.provisioning.RcsProvisioningConfig
import kotlinx.serialization.Serializable
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class KeyMaterialException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Injectable AEAD wrapping boundary for all secrets stored at rest (Room/DataStore).
 * Production builds inject [AndroidKeyStoreCipher]; pure JVM tests inject [InMemoryAesGcmCipher].
 */
interface KeyCipher {
    fun encrypt(aad: ByteArray, plaintext: ByteArray): ByteArray
    fun decrypt(aad: ByteArray, ciphertext: ByteArray): ByteArray
}

internal object WrappedBlobFormat {
    const val VERSION_V1: Byte = 0x01
    const val GCM_IV_BYTES: Int = 12
    const val GCM_TAG_BITS: Int = 128
    const val GCM_TAG_BYTES: Int = GCM_TAG_BITS / 8
    const val HEADER_BYTES: Int = 2
    const val MIN_BLOB_BYTES: Int = HEADER_BYTES + GCM_IV_BYTES + GCM_TAG_BYTES

    fun pack(iv: ByteArray, ciphertextAndTag: ByteArray): ByteArray {
        require(iv.size == GCM_IV_BYTES) { "Expected $GCM_IV_BYTES-byte IV, got ${iv.size}" }
        val out = ByteArray(HEADER_BYTES + iv.size + ciphertextAndTag.size)
        out[0] = VERSION_V1
        out[1] = iv.size.toByte()
        System.arraycopy(iv, 0, out, HEADER_BYTES, iv.size)
        System.arraycopy(ciphertextAndTag, 0, out, HEADER_BYTES + iv.size, ciphertextAndTag.size)
        return out
    }

    fun unpack(blob: ByteArray): Pair<ByteArray, ByteArray> {
        if (blob.size < MIN_BLOB_BYTES) {
            throw KeyMaterialException("Wrapped secret blob is truncated (${blob.size} bytes)")
        }
        val version = blob[0]
        if (version != VERSION_V1) {
            throw KeyMaterialException("Unsupported wrapped secret version: $version")
        }
        val ivLen = blob[1].toInt() and 0xFF
        if (ivLen != GCM_IV_BYTES || blob.size < HEADER_BYTES + ivLen + GCM_TAG_BYTES) {
            throw KeyMaterialException("Invalid wrapped secret IV length: $ivLen")
        }
        val iv = blob.copyOfRange(HEADER_BYTES, HEADER_BYTES + ivLen)
        val ciphertextAndTag = blob.copyOfRange(HEADER_BYTES + ivLen, blob.size)
        return iv to ciphertextAndTag
    }
}

/**
 * Hardware-backed Android Keystore AES-256-GCM master key cipher.
 * Uses only standard `java.security.KeyStore` / `javax.crypto` / `android.security.keystore` APIs.
 */
class AndroidKeyStoreCipher(
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : KeyCipher {
    companion object {
        const val DEFAULT_KEY_ALIAS: String = "io.lightrcs.master.aes256gcm.v1"
        private const val ANDROID_KEYSTORE: String = "AndroidKeyStore"
        private const val TRANSFORMATION: String = "AES/GCM/NoPadding"
    }

    private fun getOrCreateKey(): SecretKey {
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = keyStore.getKey(keyAlias, null) as? SecretKey
            if (existing != null) return existing

            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build()
            keyGenerator.init(spec)
            return keyGenerator.generateKey()
        } catch (t: Throwable) {
            throw KeyMaterialException("Failed to initialize AndroidKeyStore master key", t)
        }
    }

    override fun encrypt(aad: ByteArray, plaintext: ByteArray): ByteArray {
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            if (aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            val iv = cipher.iv
            val ciphertextAndTag = cipher.doFinal(plaintext)
            WrappedBlobFormat.pack(iv, ciphertextAndTag)
        } catch (e: KeyMaterialException) {
            throw e
        } catch (t: Throwable) {
            throw KeyMaterialException("AndroidKeyStore AES-GCM encryption failed", t)
        }
    }

    override fun decrypt(aad: ByteArray, ciphertext: ByteArray): ByteArray {
        val (iv, body) = WrappedBlobFormat.unpack(ciphertext)
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                getOrCreateKey(),
                GCMParameterSpec(WrappedBlobFormat.GCM_TAG_BITS, iv),
            )
            if (aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            cipher.doFinal(body)
        } catch (e: KeyMaterialException) {
            throw e
        } catch (t: Throwable) {
            throw KeyMaterialException("AndroidKeyStore AES-GCM decryption/authentication failed", t)
        }
    }
}

/**
 * Pure-JVM AES-256-GCM cipher using lightweight BouncyCastle `org.bouncycastle.crypto.*` APIs
 * directly (never registers a JCA `BouncyCastleProvider`). Designed for deterministic JVM unit tests.
 */
class InMemoryAesGcmCipher(
    keyBytes: ByteArray = generateRandomKey(),
    private val secureRandom: SecureRandom = SecureRandom(),
) : KeyCipher {
    private val key: ByteArray

    init {
        require(keyBytes.size == AES_256_KEY_BYTES) {
            "Expected $AES_256_KEY_BYTES-byte AES-256 key, got ${keyBytes.size}"
        }
        key = keyBytes.copyOf()
    }

    companion object {
        const val AES_256_KEY_BYTES: Int = 32

        fun generateRandomKey(random: SecureRandom = SecureRandom()): ByteArray =
            ByteArray(AES_256_KEY_BYTES).also { random.nextBytes(it) }
    }

    override fun encrypt(aad: ByteArray, plaintext: ByteArray): ByteArray {
        val iv = ByteArray(WrappedBlobFormat.GCM_IV_BYTES)
        secureRandom.nextBytes(iv)
        val gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
        gcm.init(
            true,
            AEADParameters(KeyParameter(key), WrappedBlobFormat.GCM_TAG_BITS, iv, aad),
        )
        val out = ByteArray(gcm.getOutputSize(plaintext.size))
        var offset = gcm.processBytes(plaintext, 0, plaintext.size, out, 0)
        offset += try {
            gcm.doFinal(out, offset)
        } catch (e: InvalidCipherTextException) {
            throw KeyMaterialException("InMemory AES-GCM encryption failed", e)
        }
        val exact = if (offset == out.size) out else out.copyOf(offset)
        return WrappedBlobFormat.pack(iv, exact)
    }

    override fun decrypt(aad: ByteArray, ciphertext: ByteArray): ByteArray {
        val (iv, body) = WrappedBlobFormat.unpack(ciphertext)
        val gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
        gcm.init(
            false,
            AEADParameters(KeyParameter(key), WrappedBlobFormat.GCM_TAG_BITS, iv, aad),
        )
        val out = ByteArray(gcm.getOutputSize(body.size))
        return try {
            var offset = gcm.processBytes(body, 0, body.size, out, 0)
            offset += gcm.doFinal(out, offset)
            if (offset == out.size) out else out.copyOf(offset)
        } catch (e: InvalidCipherTextException) {
            out.fill(0)
            throw KeyMaterialException("InMemory AES-GCM authentication failed (tampered or wrong AAD)", e)
        }
    }

    fun zeroize() {
        key.fill(0)
    }
}

/**
 * Storage-safe bundle emitted by [KeyMaterialStore.wrapProvisioningCredentials].
 * [sanitizedConfig] always has `sipAuthPassword == null` and `ftHttpCsPwd == null`.
 */
@Keep
@Serializable
data class WrappedProvisioningBundle(
    val sanitizedConfig: RcsProvisioningConfig,
    val sipPasswordWrappedB64: String? = null,
    val ftPasswordWrappedB64: String? = null,
)

/**
 * Domain-separated secret wrapping service backed by [KeyCipher].
 * Prevents cross-domain ciphertext substitution by binding every wrapped secret to an explicit
 * AAD domain prefix and logical entity identifier.
 */
class KeyMaterialStore(
    private val cipher: KeyCipher,
) {
    private val base64Encoder = Base64.getEncoder()
    private val base64Decoder = Base64.getDecoder()

    fun wrapMlsIdentityKey(sipUri: String, privateKeyBytes: ByteArray): ByteArray =
        cipher.encrypt(domainAad(DOMAIN_MLS_IDENTITY, sipUri), privateKeyBytes)

    fun unwrapMlsIdentityKey(sipUri: String, wrapped: ByteArray): ByteArray =
        cipher.decrypt(domainAad(DOMAIN_MLS_IDENTITY, sipUri), wrapped)

    fun wrapMlsEpochSecrets(groupId: ByteArray, epoch: Long, secretsBytes: ByteArray): ByteArray =
        cipher.encrypt(epochAad(groupId, epoch), secretsBytes)

    fun unwrapMlsEpochSecrets(groupId: ByteArray, epoch: Long, wrapped: ByteArray): ByteArray =
        cipher.decrypt(epochAad(groupId, epoch), wrapped)

    fun wrapMlsInitPrivateKey(refHashHex: String, initPrivateKey: ByteArray): ByteArray =
        cipher.encrypt(domainAad(DOMAIN_MLS_INIT_KEY, refHashHex), initPrivateKey)

    fun unwrapMlsInitPrivateKey(refHashHex: String, wrapped: ByteArray): ByteArray =
        cipher.decrypt(domainAad(DOMAIN_MLS_INIT_KEY, refHashHex), wrapped)

    fun wrapSipPassword(impiAuthUser: String, password: String): ByteArray {
        val bytes = password.toByteArray(Charsets.UTF_8)
        return try {
            cipher.encrypt(domainAad(DOMAIN_SIP_PASSWORD, impiAuthUser), bytes)
        } finally {
            bytes.fill(0)
        }
    }

    fun unwrapSipPassword(impiAuthUser: String, wrapped: ByteArray): String {
        val plain = cipher.decrypt(domainAad(DOMAIN_SIP_PASSWORD, impiAuthUser), wrapped)
        return try {
            String(plain, Charsets.UTF_8)
        } finally {
            plain.fill(0)
        }
    }

    fun wrapFtPassword(ftUser: String, password: String): ByteArray {
        val bytes = password.toByteArray(Charsets.UTF_8)
        return try {
            cipher.encrypt(domainAad(DOMAIN_FT_PASSWORD, ftUser), bytes)
        } finally {
            bytes.fill(0)
        }
    }

    fun unwrapFtPassword(ftUser: String, wrapped: ByteArray): String {
        val plain = cipher.decrypt(domainAad(DOMAIN_FT_PASSWORD, ftUser), wrapped)
        return try {
            String(plain, Charsets.UTF_8)
        } finally {
            plain.fill(0)
        }
    }

    fun wrapPushTickleSecret(keyId: String, secretBytes: ByteArray): ByteArray =
        cipher.encrypt(domainAad(DOMAIN_PUSH_HMAC_SECRET, keyId), secretBytes)

    fun unwrapPushTickleSecret(keyId: String, wrapped: ByteArray): ByteArray =
        cipher.decrypt(domainAad(DOMAIN_PUSH_HMAC_SECRET, keyId), wrapped)

    fun wrapAcsAuthToken(acsUrl: String, token: String): ByteArray {
        val bytes = token.toByteArray(Charsets.UTF_8)
        return try {
            cipher.encrypt(domainAad(DOMAIN_ACS_TOKEN, acsUrl), bytes)
        } finally {
            bytes.fill(0)
        }
    }

    fun unwrapAcsAuthToken(acsUrl: String, wrapped: ByteArray): String {
        val plain = cipher.decrypt(domainAad(DOMAIN_ACS_TOKEN, acsUrl), wrapped)
        return try {
            String(plain, Charsets.UTF_8)
        } finally {
            plain.fill(0)
        }
    }

    fun wrapMediaKey(attachmentId: String, keyAndIvBytes: ByteArray): ByteArray =
        cipher.encrypt(domainAad(DOMAIN_MEDIA_KEY, attachmentId), keyAndIvBytes)

    fun unwrapMediaKey(attachmentId: String, wrapped: ByteArray): ByteArray =
        cipher.decrypt(domainAad(DOMAIN_MEDIA_KEY, attachmentId), wrapped)

    /**
     * Strips plaintext SIP/FT passwords from [config] via [RcsProvisioningConfig.sanitizedForStorage]
     * and returns a [WrappedProvisioningBundle] safe for DataStore/Room JSON persistence.
     */
    fun wrapProvisioningCredentials(config: RcsProvisioningConfig): WrappedProvisioningBundle {
        val sanitized = config.sanitizedForStorage()
        val sipWrapped = config.sipAuthPassword?.takeIf { it.isNotEmpty() }?.let { pwd ->
            base64Encoder.encodeToString(wrapSipPassword(config.impiAuthUser, pwd))
        }
        val ftUserKey = config.ftHttpCsUser ?: config.impuSipUri
        val ftWrapped = config.ftHttpCsPwd?.takeIf { it.isNotEmpty() }?.let { pwd ->
            base64Encoder.encodeToString(wrapFtPassword(ftUserKey, pwd))
        }
        return WrappedProvisioningBundle(
            sanitizedConfig = sanitized,
            sipPasswordWrappedB64 = sipWrapped,
            ftPasswordWrappedB64 = ftWrapped,
        )
    }

    /** Restores transient in-memory credentials from a persisted [WrappedProvisioningBundle]. */
    fun unwrapProvisioningCredentials(bundle: WrappedProvisioningBundle): RcsProvisioningConfig {
        val base = bundle.sanitizedConfig
        val sipPwd = bundle.sipPasswordWrappedB64?.let { b64 ->
            unwrapSipPassword(base.impiAuthUser, decodeB64Strict(b64))
        }
        val ftUserKey = base.ftHttpCsUser ?: base.impuSipUri
        val ftPwd = bundle.ftPasswordWrappedB64?.let { b64 ->
            unwrapFtPassword(ftUserKey, decodeB64Strict(b64))
        }
        return base.copy(
            sipAuthPassword = sipPwd,
            ftHttpCsPwd = ftPwd,
        )
    }

    private fun decodeB64Strict(encoded: String): ByteArray =
        try {
            base64Decoder.decode(encoded)
        } catch (e: IllegalArgumentException) {
            throw KeyMaterialException("Corrupted Base64 wrapped secret blob", e)
        }

    private fun domainAad(domain: String, identifier: String): ByteArray =
        "lightrcs:v1:$domain:$identifier".toByteArray(Charsets.UTF_8)

    private fun epochAad(groupId: ByteArray, epoch: Long): ByteArray {
        val hex = groupId.joinToString(separator = "") { b -> "%02x".format(b.toInt() and 0xFF) }
        return "lightrcs:v1:$DOMAIN_MLS_EPOCH:$hex:$epoch".toByteArray(Charsets.UTF_8)
    }

    companion object {
        private const val DOMAIN_MLS_IDENTITY = "mls-identity"
        private const val DOMAIN_MLS_EPOCH = "mls-epoch"
        private const val DOMAIN_MLS_INIT_KEY = "mls-init-key"
        private const val DOMAIN_SIP_PASSWORD = "sip-password"
        private const val DOMAIN_FT_PASSWORD = "ft-password"
        private const val DOMAIN_PUSH_HMAC_SECRET = "push-hmac"
        private const val DOMAIN_ACS_TOKEN = "acs-token"
        private const val DOMAIN_MEDIA_KEY = "media-key"

        fun zeroize(bytes: ByteArray?) {
            bytes?.fill(0)
        }
    }
}
