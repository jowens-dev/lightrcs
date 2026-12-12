package io.lightrcs.mls

import java.security.SecureRandom
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/** Base exception for cryptographic or protocol validation errors in the MLS engine. */
open class MlsCryptoException(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

/** Thrown when a message generation/nonce replay or out-of-window generation jump is detected. */
class MlsReplayException(message: String) : MlsCryptoException(message)

/** Thrown when MLS group/tree/signature/parent-hash validation fails. */
class MlsValidationException(
    message: String,
    cause: Throwable? = null,
) : MlsCryptoException(message, cause)

/** Thrown when an invalid engine state transition is attempted (e.g. unmerged pending commit). */
class MlsStateException(message: String) : MlsCryptoException(message)

/** Ed25519 signature key pair (raw 32-byte keys). */
data class MlsSignatureKeyPair(
    val publicKey: ByteArray,
    val privateKey: ByteArray,
) {
    fun zeroize() {
        privateKey.fill(0)
    }

    override fun equals(other: Any?): Boolean =
        other is MlsSignatureKeyPair &&
            publicKey.contentEquals(other.publicKey) &&
            privateKey.contentEquals(other.privateKey)

    override fun hashCode(): Int =
        31 * publicKey.contentHashCode() + privateKey.contentHashCode()
}

/** X25519 HPKE KEM key pair (raw 32-byte keys). */
data class MlsHpkeKeyPair(
    val publicKey: ByteArray,
    val privateKey: ByteArray,
) {
    fun zeroize() {
        privateKey.fill(0)
    }

    override fun equals(other: Any?): Boolean =
        other is MlsHpkeKeyPair &&
            publicKey.contentEquals(other.publicKey) &&
            privateKey.contentEquals(other.privateKey)

    override fun hashCode(): Int =
        31 * publicKey.contentHashCode() + privateKey.contentHashCode()
}

/** RFC 9420 §7.6 `HPKECiphertext`. */
data class MlsHpkeCiphertext(
    val kemOutput: ByteArray,
    val ciphertext: ByteArray,
) {
    fun encode(writer: MlsTlsWriter) {
        writer.writeOpaqueVar(kemOutput)
        writer.writeOpaqueVar(ciphertext)
    }

    override fun equals(other: Any?): Boolean =
        other is MlsHpkeCiphertext &&
            kemOutput.contentEquals(other.kemOutput) &&
            ciphertext.contentEquals(other.ciphertext)

    override fun hashCode(): Int =
        31 * kemOutput.contentHashCode() + ciphertext.contentHashCode()

    companion object {
        fun decode(reader: MlsTlsReader): MlsHpkeCiphertext =
            MlsHpkeCiphertext(
                kemOutput = reader.readOpaqueVar(),
                ciphertext = reader.readOpaqueVar(),
            )
    }
}

/** RFC 9420 §8.4 `PreSharedKeyID`. */
sealed class MlsPreSharedKeyId {
    abstract val pskNonce: ByteArray

    data class External(
        val pskId: ByteArray,
        override val pskNonce: ByteArray,
    ) : MlsPreSharedKeyId() {
        override fun equals(other: Any?): Boolean =
            other is External &&
                pskId.contentEquals(other.pskId) &&
                pskNonce.contentEquals(other.pskNonce)

        override fun hashCode(): Int =
            31 * pskId.contentHashCode() + pskNonce.contentHashCode()
    }

    data class Resumption(
        val usage: Int,
        val pskGroupId: ByteArray,
        val pskEpoch: Long,
        override val pskNonce: ByteArray,
    ) : MlsPreSharedKeyId() {
        override fun equals(other: Any?): Boolean =
            other is Resumption &&
                usage == other.usage &&
                pskGroupId.contentEquals(other.pskGroupId) &&
                pskEpoch == other.pskEpoch &&
                pskNonce.contentEquals(other.pskNonce)

        override fun hashCode(): Int {
            var res = usage
            res = 31 * res + pskGroupId.contentHashCode()
            res = 31 * res + pskEpoch.hashCode()
            res = 31 * res + pskNonce.contentHashCode()
            return res
        }
    }

    fun encode(writer: MlsTlsWriter) {
        when (this) {
            is External -> {
                writer.writeUint8(PSK_TYPE_EXTERNAL)
                writer.writeOpaqueVar(pskId)
                writer.writeOpaqueVar(pskNonce)
            }
            is Resumption -> {
                writer.writeUint8(PSK_TYPE_RESUMPTION)
                writer.writeUint8(usage)
                writer.writeOpaqueVar(pskGroupId)
                writer.writeUint64(pskEpoch)
                writer.writeOpaqueVar(pskNonce)
            }
        }
    }

    companion object {
        const val PSK_TYPE_EXTERNAL = 1
        const val PSK_TYPE_RESUMPTION = 2

        const val RESUMPTION_USAGE_APPLICATION = 1
        const val RESUMPTION_USAGE_REINIT = 2
        const val RESUMPTION_USAGE_BRANCH = 3

        fun decode(reader: MlsTlsReader): MlsPreSharedKeyId {
            return when (val type = reader.readUint8()) {
                PSK_TYPE_EXTERNAL -> {
                    val pskId = reader.readOpaqueVar()
                    val nonce = reader.readOpaqueVar()
                    External(pskId, nonce)
                }
                PSK_TYPE_RESUMPTION -> {
                    val usage = reader.readUint8()
                    if (usage !in RESUMPTION_USAGE_APPLICATION..RESUMPTION_USAGE_BRANCH) {
                        throw MlsCodecException("Invalid ResumptionPSKUsage: $usage")
                    }
                    val groupId = reader.readOpaqueVar()
                    val epoch = reader.readUint64()
                    val nonce = reader.readOpaqueVar()
                    Resumption(usage, groupId, epoch, nonce)
                }
                else -> throw MlsCodecException("Invalid PSKType: $type")
            }
        }
    }
}

/**
 * Pure-Kotlin RFC 9420 Cipher Suite `0x0001` (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`)
 * cryptographic primitives built exclusively on BouncyCastle lightweight `org.bouncycastle.crypto.*`
 * APIs (never registers a JCA Security Provider).
 */
object MlsCrypto {
    const val PROTOCOL_VERSION_MLS10: Int = 0x0001
    const val CIPHER_SUITE_ID: Int = 0x0001

    const val KDF_NH: Int = 32
    const val AEAD_NK: Int = 16
    const val AEAD_NN: Int = 12
    const val AEAD_NT: Int = 16
    const val REUSE_GUARD_SIZE: Int = 4
    const val X25519_KEY_SIZE: Int = 32
    const val ED25519_KEY_SIZE: Int = 32
    const val ED25519_SIG_SIZE: Int = 64

    private const val MLS_LABEL_PREFIX = "MLS 1.0 "
    const val LABEL_KEY_PACKAGE_REF = "MLS 1.0 KeyPackage Reference"
    const val LABEL_PROPOSAL_REF = "MLS 1.0 Proposal Reference"
    val EXTERNAL_INIT_EXPORT_CONTEXT: ByteArray = "MLS 1.0 external init secret".encodeToByteArray()

    /** Computes SHA-256 over the concatenation of [chunks]. */
    fun sha256(vararg chunks: ByteArray): ByteArray {
        val digest = SHA256Digest()
        for (chunk in chunks) {
            if (chunk.isNotEmpty()) {
                digest.update(chunk, 0, chunk.size)
            }
        }
        val out = ByteArray(KDF_NH)
        digest.doFinal(out, 0)
        return out
    }

    /** Computes HMAC-SHA256(key, data). */
    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val hmac = HMac(SHA256Digest())
        hmac.init(KeyParameter(key))
        if (data.isNotEmpty()) {
            hmac.update(data, 0, data.size)
        }
        val out = ByteArray(KDF_NH)
        hmac.doFinal(out, 0)
        return out
    }

    /** Constant-time byte array equality check for MACs and confirmation tags. */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    /** RFC 5869 HKDF-Extract(salt, ikm) using SHA-256. Empty salt defaults to 32 zero bytes. */
    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val effectiveSalt = if (salt.isEmpty()) ByteArray(KDF_NH) else salt
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        return hkdf.extractPRK(effectiveSalt, ikm)
    }

    /** RFC 5869 HKDF-Expand(prk, info, length) using SHA-256. */
    fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        if (length < 0 || length > 255 * KDF_NH) {
            throw MlsCryptoException("HKDF-Expand length out of range: $length")
        }
        if (length == 0) return ByteArray(0)
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters.skipExtractParameters(prk, info))
        val out = ByteArray(length)
        hkdf.generateBytes(out, 0, length)
        return out
    }

    /** RFC 9420 §8 `ExpandWithLabel(Secret, Label, Context, Length)`. */
    fun expandWithLabel(
        secret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray {
        val kdfLabel = MlsTlsCodec.encode {
            writeUint16(length)
            writeOpaqueVar((MLS_LABEL_PREFIX + label).encodeToByteArray())
            writeOpaqueVar(context)
        }
        return hkdfExpand(secret, kdfLabel, length)
    }

    /** RFC 9420 §8 `DeriveSecret(Secret, Label) = ExpandWithLabel(Secret, Label, "", KDF.Nh)`. */
    fun deriveSecret(secret: ByteArray, label: String): ByteArray =
        expandWithLabel(secret, label, ByteArray(0), KDF_NH)

    /** RFC 9420 §9.1 `DeriveTreeSecret(Secret, Label, Generation, Length)` (uint32 generation). */
    fun deriveTreeSecret(
        secret: ByteArray,
        label: String,
        generation: Long,
        length: Int,
    ): ByteArray {
        val genBytes = MlsTlsCodec.encode(4) { writeUint32(generation) }
        return expandWithLabel(secret, label, genBytes, length)
    }

    /** Convenience overload for non-negative [Int] generation numbers. */
    fun deriveTreeSecret(
        secret: ByteArray,
        label: String,
        generation: Int,
        length: Int,
    ): ByteArray = deriveTreeSecret(secret, label, generation.toLong() and 0xFFFF_FFFFL, length)

    /**
     * RFC 9420 §5.2 `RefHash(label, value) = Hash(RefHashInput { label<V>; value<V>; })`.
     * Note: callers pass the full label (e.g., `"MLS 1.0 KeyPackage Reference"`).
     */
    fun refHash(label: String, value: ByteArray): ByteArray {
        val input = MlsTlsCodec.encode {
            writeOpaqueVar(label.encodeToByteArray())
            writeOpaqueVar(value)
        }
        return sha256(input)
    }

    /** RFC 9420 §5.2 `MakeKeyPackageRef(encodedKeyPackage)`. */
    fun makeKeyPackageRef(encodedKeyPackage: ByteArray): ByteArray =
        refHash(LABEL_KEY_PACKAGE_REF, encodedKeyPackage)

    /** RFC 9420 §5.2 `MakeProposalRef(encodedAuthenticatedContent)`. */
    fun makeProposalRef(encodedAuthenticatedContent: ByteArray): ByteArray =
        refHash(LABEL_PROPOSAL_REF, encodedAuthenticatedContent)

    /** Generates a fresh Ed25519 signature key pair. */
    fun generateSignatureKeyPair(random: SecureRandom = SecureRandom()): MlsSignatureKeyPair {
        val generator = Ed25519KeyPairGenerator()
        generator.init(Ed25519KeyGenerationParameters(random))
        val pair = generator.generateKeyPair()
        val pub = (pair.public as Ed25519PublicKeyParameters).encoded
        val priv = (pair.private as Ed25519PrivateKeyParameters).encoded
        return MlsSignatureKeyPair(pub, priv)
    }

    /** Reconstructs an Ed25519 key pair from a 32-byte private key seed. */
    fun signatureKeyPairFromPrivate(privateKey: ByteArray): MlsSignatureKeyPair {
        if (privateKey.size != ED25519_KEY_SIZE) {
            throw MlsCryptoException("Ed25519 private key must be $ED25519_KEY_SIZE bytes, got ${privateKey.size}")
        }
        val privParams = Ed25519PrivateKeyParameters(privateKey, 0)
        val pubParams = privParams.generatePublicKey()
        return MlsSignatureKeyPair(pubParams.encoded, privateKey.copyOf())
    }

    /** RFC 9420 §5.1.2 `SignWithLabel(SignatureKey, Label, Content)` using Ed25519. */
    fun signWithLabel(
        privateKey: ByteArray,
        label: String,
        content: ByteArray,
    ): ByteArray {
        if (privateKey.size != ED25519_KEY_SIZE) {
            throw MlsCryptoException("Ed25519 private key must be $ED25519_KEY_SIZE bytes, got ${privateKey.size}")
        }
        val signContent = MlsTlsCodec.encode {
            writeOpaqueVar((MLS_LABEL_PREFIX + label).encodeToByteArray())
            writeOpaqueVar(content)
        }
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(privateKey, 0))
        signer.update(signContent, 0, signContent.size)
        return signer.generateSignature()
    }

    /** RFC 9420 §5.1.2 `VerifyWithLabel(VerificationKey, Label, Content, SignatureValue)` using Ed25519. */
    fun verifyWithLabel(
        publicKey: ByteArray,
        label: String,
        content: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKey.size != ED25519_KEY_SIZE || signature.size != ED25519_SIG_SIZE) {
            return false
        }
        return try {
            val signContent = MlsTlsCodec.encode {
                writeOpaqueVar((MLS_LABEL_PREFIX + label).encodeToByteArray())
                writeOpaqueVar(content)
            }
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            verifier.update(signContent, 0, signContent.size)
            verifier.verifySignature(signature)
        } catch (_: RuntimeException) {
            false
        }
    }

    private fun newHpke(): HPKE = HPKE(
        HPKE.mode_base,
        HPKE.kem_X25519_SHA256,
        HPKE.kdf_HKDF_SHA256,
        HPKE.aead_AES_GCM128,
    )

    /** Generates a fresh X25519 HPKE KEM key pair. */
    fun generateHpkeKeyPair(random: SecureRandom = SecureRandom()): MlsHpkeKeyPair {
        val generator = X25519KeyPairGenerator()
        generator.init(X25519KeyGenerationParameters(random))
        val pair = generator.generateKeyPair()
        val pub = (pair.public as X25519PublicKeyParameters).encoded
        val priv = (pair.private as X25519PrivateKeyParameters).encoded
        return MlsHpkeKeyPair(pub, priv)
    }

    /** RFC 9180 §7.1.3 `DHKEM(X25519, HKDF-SHA256).DeriveKeyPair(ikm)`. */
    fun deriveHpkeKeyPair(ikm: ByteArray): MlsHpkeKeyPair {
        val hpke = newHpke()
        val pair = hpke.deriveKeyPair(ikm)
        val pub = hpke.serializePublicKey(pair.public)
        val priv = hpke.serializePrivateKey(pair.private)
        return MlsHpkeKeyPair(pub, priv)
    }

    /** Reconstructs an X25519 key pair from a 32-byte private key. */
    fun hpkeKeyPairFromPrivate(privateKey: ByteArray): MlsHpkeKeyPair {
        if (privateKey.size != X25519_KEY_SIZE) {
            throw MlsCryptoException("X25519 private key must be $X25519_KEY_SIZE bytes, got ${privateKey.size}")
        }
        val privParams = X25519PrivateKeyParameters(privateKey, 0)
        val pubParams = privParams.generatePublicKey()
        return MlsHpkeKeyPair(pubParams.encoded, privateKey.copyOf())
    }

    /** Raw X25519 Diffie-Hellman agreement helper. */
    fun x25519Agreement(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        if (privateKey.size != X25519_KEY_SIZE || peerPublicKey.size != X25519_KEY_SIZE) {
            throw MlsCryptoException("X25519 keys must be $X25519_KEY_SIZE bytes")
        }
        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(privateKey, 0))
        val out = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(peerPublicKey, 0), out, 0)
        return out
    }

    /** RFC 9420 §5.1.3 `EncryptWithLabel(PublicKey, Label, Context, Plaintext)`. */
    fun encryptWithLabel(
        recipientPublicKey: ByteArray,
        label: String,
        context: ByteArray,
        plaintext: ByteArray,
    ): MlsHpkeCiphertext {
        if (recipientPublicKey.size != X25519_KEY_SIZE) {
            throw MlsCryptoException("X25519 public key must be $X25519_KEY_SIZE bytes, got ${recipientPublicKey.size}")
        }
        val encryptContext = MlsTlsCodec.encode {
            writeOpaqueVar((MLS_LABEL_PREFIX + label).encodeToByteArray())
            writeOpaqueVar(context)
        }
        return try {
            val hpke = newHpke()
            val pkR = hpke.deserializePublicKey(recipientPublicKey)
            val senderCtx = hpke.setupBaseS(pkR, encryptContext)
            val ciphertext = senderCtx.seal(ByteArray(0), plaintext)
            MlsHpkeCiphertext(senderCtx.encapsulation, ciphertext)
        } catch (e: InvalidCipherTextException) {
            throw MlsCryptoException("HPKE EncryptWithLabel failed", e)
        } catch (e: RuntimeException) {
            throw MlsCryptoException("HPKE EncryptWithLabel failed: ${e.message}", e)
        }
    }

    /** RFC 9420 §5.1.3 `DecryptWithLabel(PrivateKey, Label, Context, KEMOutput, Ciphertext)`. */
    fun decryptWithLabel(
        recipientPrivateKey: ByteArray,
        label: String,
        context: ByteArray,
        kemOutput: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        if (recipientPrivateKey.size != X25519_KEY_SIZE) {
            throw MlsCryptoException("X25519 private key must be $X25519_KEY_SIZE bytes, got ${recipientPrivateKey.size}")
        }
        if (kemOutput.size != X25519_KEY_SIZE) {
            throw MlsCryptoException("HPKE kem_output must be $X25519_KEY_SIZE bytes, got ${kemOutput.size}")
        }
        val encryptContext = MlsTlsCodec.encode {
            writeOpaqueVar((MLS_LABEL_PREFIX + label).encodeToByteArray())
            writeOpaqueVar(context)
        }
        return try {
            val privParams = X25519PrivateKeyParameters(recipientPrivateKey, 0)
            val keyPair = AsymmetricCipherKeyPair(privParams.generatePublicKey(), privParams)
            val hpke = newHpke()
            val receiverCtx = hpke.setupBaseR(kemOutput, keyPair, encryptContext)
            receiverCtx.open(ByteArray(0), ciphertext)
        } catch (e: InvalidCipherTextException) {
            throw MlsCryptoException("HPKE DecryptWithLabel authentication failed", e)
        } catch (e: RuntimeException) {
            throw MlsCryptoException("HPKE DecryptWithLabel failed: ${e.message}", e)
        }
    }

    /** RFC 9420 §8.3 ExternalInit sender-side HPKE setup + export (`SetupBaseS` + `context.export`). */
    fun hpkeSetupBaseSExport(
        recipientPublicKey: ByteArray,
        info: ByteArray = ByteArray(0),
        exporterContext: ByteArray = EXTERNAL_INIT_EXPORT_CONTEXT,
        length: Int = KDF_NH,
    ): Pair<ByteArray, ByteArray> {
        if (recipientPublicKey.size != X25519_KEY_SIZE) {
            throw MlsCryptoException("External public key must be $X25519_KEY_SIZE bytes")
        }
        return try {
            val hpke = newHpke()
            val pkR = hpke.deserializePublicKey(recipientPublicKey)
            val senderCtx = hpke.setupBaseS(pkR, info)
            val exported = senderCtx.export(exporterContext, length)
            senderCtx.encapsulation to exported
        } catch (e: RuntimeException) {
            throw MlsCryptoException("HPKE SetupBaseS export failed: ${e.message}", e)
        }
    }

    /** RFC 9420 §8.3 ExternalInit receiver-side HPKE setup + export (`SetupBaseR` + `context.export`). */
    fun hpkeSetupBaseRExport(
        kemOutput: ByteArray,
        recipientPrivateKey: ByteArray,
        info: ByteArray = ByteArray(0),
        exporterContext: ByteArray = EXTERNAL_INIT_EXPORT_CONTEXT,
        length: Int = KDF_NH,
    ): ByteArray {
        if (kemOutput.size != X25519_KEY_SIZE || recipientPrivateKey.size != X25519_KEY_SIZE) {
            throw MlsCryptoException("Invalid X25519 key or kem_output size for ExternalInit")
        }
        return try {
            val privParams = X25519PrivateKeyParameters(recipientPrivateKey, 0)
            val keyPair = AsymmetricCipherKeyPair(privParams.generatePublicKey(), privParams)
            val hpke = newHpke()
            val receiverCtx = hpke.setupBaseR(kemOutput, keyPair, info)
            receiverCtx.export(exporterContext, length)
        } catch (e: RuntimeException) {
            throw MlsCryptoException("HPKE SetupBaseR export failed: ${e.message}", e)
        }
    }

    /** AES-128-GCM authenticated encryption using BouncyCastle lightweight `GCMBlockCipher`. */
    fun aeadEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        if (key.size != AEAD_NK) {
            throw MlsCryptoException("AES-128-GCM key must be $AEAD_NK bytes, got ${key.size}")
        }
        if (nonce.size != AEAD_NN) {
            throw MlsCryptoException("AES-128-GCM nonce must be $AEAD_NN bytes, got ${nonce.size}")
        }
        val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
        cipher.init(true, AEADParameters(KeyParameter(key), AEAD_NT * 8, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        var len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        try {
            len += cipher.doFinal(out, len)
        } catch (e: InvalidCipherTextException) {
            out.fill(0)
            throw MlsCryptoException("AES-128-GCM encryption failed", e)
        }
        return if (len == out.size) out else out.copyOf(len)
    }

    /** AES-128-GCM authenticated decryption using BouncyCastle lightweight `GCMBlockCipher`. */
    fun aeadDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        if (key.size != AEAD_NK) {
            throw MlsCryptoException("AES-128-GCM key must be $AEAD_NK bytes, got ${key.size}")
        }
        if (nonce.size != AEAD_NN) {
            throw MlsCryptoException("AES-128-GCM nonce must be $AEAD_NN bytes, got ${nonce.size}")
        }
        if (ciphertext.size < AEAD_NT) {
            throw MlsCryptoException("AES-128-GCM ciphertext shorter than tag size: ${ciphertext.size}")
        }
        val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
        cipher.init(false, AEADParameters(KeyParameter(key), AEAD_NT * 8, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(ciphertext.size))
        return try {
            var len = cipher.processBytes(ciphertext, 0, ciphertext.size, out, 0)
            len += cipher.doFinal(out, len)
            if (len == out.size) out else out.copyOf(len)
        } catch (e: InvalidCipherTextException) {
            out.fill(0)
            throw MlsCryptoException("AES-128-GCM authentication tag verification failed", e)
        }
    }

    /** RFC 9420 §6.3.1: XORs the 4-byte [reuseGuard] into the first 4 bytes of the 12-byte [nonce]. */
    fun xorReuseGuard(nonce: ByteArray, reuseGuard: ByteArray): ByteArray {
        if (nonce.size != AEAD_NN) {
            throw MlsCryptoException("Nonce must be $AEAD_NN bytes, got ${nonce.size}")
        }
        if (reuseGuard.size != REUSE_GUARD_SIZE) {
            throw MlsCryptoException("Reuse guard must be $REUSE_GUARD_SIZE bytes, got ${reuseGuard.size}")
        }
        val guarded = nonce.copyOf()
        for (i in 0 until REUSE_GUARD_SIZE) {
            guarded[i] = (guarded[i].toInt() xor reuseGuard[i].toInt()).toByte()
        }
        return guarded
    }

    /** Generates [length] cryptographically secure random bytes. */
    fun randomBytes(length: Int, random: SecureRandom = SecureRandom()): ByteArray {
        val out = ByteArray(length)
        random.nextBytes(out)
        return out
    }
}

/** Complete set of per-epoch secrets derived by RFC 9420 §8 Key Schedule. */
data class MlsEpochSecrets(
    val joinerSecret: ByteArray,
    val welcomeSecret: ByteArray,
    val epochSecret: ByteArray,
    val senderDataSecret: ByteArray,
    val encryptionSecret: ByteArray,
    val exporterSecret: ByteArray,
    val externalSecret: ByteArray,
    val externalPublicKey: ByteArray,
    val externalPrivateKey: ByteArray,
    val confirmationKey: ByteArray,
    val membershipKey: ByteArray,
    val resumptionPsk: ByteArray,
    val epochAuthenticator: ByteArray,
    val initSecret: ByteArray,
) {
    /** Overwrites all secret byte arrays in memory with zeros. */
    fun zeroize() {
        joinerSecret.fill(0)
        welcomeSecret.fill(0)
        epochSecret.fill(0)
        senderDataSecret.fill(0)
        encryptionSecret.fill(0)
        exporterSecret.fill(0)
        externalSecret.fill(0)
        externalPrivateKey.fill(0)
        confirmationKey.fill(0)
        membershipKey.fill(0)
        resumptionPsk.fill(0)
        epochAuthenticator.fill(0)
        initSecret.fill(0)
    }

    fun copyDeep(): MlsEpochSecrets = MlsEpochSecrets(
        joinerSecret = joinerSecret.copyOf(),
        welcomeSecret = welcomeSecret.copyOf(),
        epochSecret = epochSecret.copyOf(),
        senderDataSecret = senderDataSecret.copyOf(),
        encryptionSecret = encryptionSecret.copyOf(),
        exporterSecret = exporterSecret.copyOf(),
        externalSecret = externalSecret.copyOf(),
        externalPublicKey = externalPublicKey.copyOf(),
        externalPrivateKey = externalPrivateKey.copyOf(),
        confirmationKey = confirmationKey.copyOf(),
        membershipKey = membershipKey.copyOf(),
        resumptionPsk = resumptionPsk.copyOf(),
        epochAuthenticator = epochAuthenticator.copyOf(),
        initSecret = initSecret.copyOf(),
    )

    fun encode(writer: MlsTlsWriter) {
        writer.writeOpaqueVar(joinerSecret)
        writer.writeOpaqueVar(welcomeSecret)
        writer.writeOpaqueVar(epochSecret)
        writer.writeOpaqueVar(senderDataSecret)
        writer.writeOpaqueVar(encryptionSecret)
        writer.writeOpaqueVar(exporterSecret)
        writer.writeOpaqueVar(externalSecret)
        writer.writeOpaqueVar(externalPublicKey)
        writer.writeOpaqueVar(externalPrivateKey)
        writer.writeOpaqueVar(confirmationKey)
        writer.writeOpaqueVar(membershipKey)
        writer.writeOpaqueVar(resumptionPsk)
        writer.writeOpaqueVar(epochAuthenticator)
        writer.writeOpaqueVar(initSecret)
    }

    override fun equals(other: Any?): Boolean =
        other is MlsEpochSecrets &&
            joinerSecret.contentEquals(other.joinerSecret) &&
            welcomeSecret.contentEquals(other.welcomeSecret) &&
            epochSecret.contentEquals(other.epochSecret) &&
            senderDataSecret.contentEquals(other.senderDataSecret) &&
            encryptionSecret.contentEquals(other.encryptionSecret) &&
            exporterSecret.contentEquals(other.exporterSecret) &&
            externalSecret.contentEquals(other.externalSecret) &&
            externalPublicKey.contentEquals(other.externalPublicKey) &&
            externalPrivateKey.contentEquals(other.externalPrivateKey) &&
            confirmationKey.contentEquals(other.confirmationKey) &&
            membershipKey.contentEquals(other.membershipKey) &&
            resumptionPsk.contentEquals(other.resumptionPsk) &&
            epochAuthenticator.contentEquals(other.epochAuthenticator) &&
            initSecret.contentEquals(other.initSecret)

    override fun hashCode(): Int =
        31 * epochSecret.contentHashCode() + initSecret.contentHashCode()

    companion object {
        fun decode(reader: MlsTlsReader): MlsEpochSecrets = MlsEpochSecrets(
            joinerSecret = reader.readOpaqueVar(),
            welcomeSecret = reader.readOpaqueVar(),
            epochSecret = reader.readOpaqueVar(),
            senderDataSecret = reader.readOpaqueVar(),
            encryptionSecret = reader.readOpaqueVar(),
            exporterSecret = reader.readOpaqueVar(),
            externalSecret = reader.readOpaqueVar(),
            externalPublicKey = reader.readOpaqueVar(),
            externalPrivateKey = reader.readOpaqueVar(),
            confirmationKey = reader.readOpaqueVar(),
            membershipKey = reader.readOpaqueVar(),
            resumptionPsk = reader.readOpaqueVar(),
            epochAuthenticator = reader.readOpaqueVar(),
            initSecret = reader.readOpaqueVar(),
        )
    }
}

/** RFC 9420 §8 Key Schedule, Transcript Hashes, PSK chaining, and MLS-Exporter. */
object MlsKeySchedule {

    /**
     * Full RFC 9420 §8 Key Schedule step advancing from [prevInitSecret] + [commitSecret]
     * under [groupContextBytes] and optional [pskSecret].
     */
    fun deriveEpochSecrets(
        prevInitSecret: ByteArray,
        commitSecret: ByteArray,
        groupContextBytes: ByteArray,
        pskSecret: ByteArray = ByteArray(MlsCrypto.KDF_NH),
    ): MlsEpochSecrets {
        val extracted = MlsCrypto.hkdfExtract(prevInitSecret, commitSecret)
        val joinerSecret = MlsCrypto.expandWithLabel(
            secret = extracted,
            label = "joiner",
            context = groupContextBytes,
            length = MlsCrypto.KDF_NH,
        )
        extracted.fill(0)
        return deriveFromJoinerSecret(joinerSecret, groupContextBytes, pskSecret)
    }

    /** RFC 9420 §8 Key Schedule step starting from `joiner_secret` (used on Welcome join). */
    fun deriveFromJoinerSecret(
        joinerSecret: ByteArray,
        groupContextBytes: ByteArray,
        pskSecret: ByteArray = ByteArray(MlsCrypto.KDF_NH),
    ): MlsEpochSecrets {
        val memberSecret = MlsCrypto.hkdfExtract(joinerSecret, pskSecret)
        val welcomeSecret = MlsCrypto.deriveSecret(memberSecret, "welcome")
        val epochSecret = MlsCrypto.expandWithLabel(
            secret = memberSecret,
            label = "epoch",
            context = groupContextBytes,
            length = MlsCrypto.KDF_NH,
        )
        memberSecret.fill(0)
        return deriveFromEpochSecret(
            epochSecret = epochSecret,
            joinerSecret = joinerSecret.copyOf(),
            welcomeSecret = welcomeSecret,
        )
    }

    /** Derives `welcome_secret` alone from `joiner_secret` + `psk_secret` (before GroupInfo is decrypted). */
    fun deriveWelcomeSecret(
        joinerSecret: ByteArray,
        pskSecret: ByteArray = ByteArray(MlsCrypto.KDF_NH),
    ): ByteArray {
        val memberSecret = MlsCrypto.hkdfExtract(joinerSecret, pskSecret)
        val welcomeSecret = MlsCrypto.deriveSecret(memberSecret, "welcome")
        memberSecret.fill(0)
        return welcomeSecret
    }

    /** RFC 9420 §12.4.3.1 `welcome_key` and `welcome_nonce` derived from `welcome_secret`. */
    fun welcomeKeyAndNonce(welcomeSecret: ByteArray): Pair<ByteArray, ByteArray> {
        val key = MlsCrypto.expandWithLabel(welcomeSecret, "key", ByteArray(0), MlsCrypto.AEAD_NK)
        val nonce = MlsCrypto.expandWithLabel(welcomeSecret, "nonce", ByteArray(0), MlsCrypto.AEAD_NN)
        return key to nonce
    }

    /** RFC 9420 §8 + §11 epoch secret expansion (used directly for epoch 0 group creation). */
    fun deriveFromEpochSecret(
        epochSecret: ByteArray,
        joinerSecret: ByteArray = ByteArray(0),
        welcomeSecret: ByteArray = ByteArray(0),
    ): MlsEpochSecrets {
        val senderDataSecret = MlsCrypto.deriveSecret(epochSecret, "sender data")
        val encryptionSecret = MlsCrypto.deriveSecret(epochSecret, "encryption")
        val exporterSecret = MlsCrypto.deriveSecret(epochSecret, "exporter")
        val externalSecret = MlsCrypto.deriveSecret(epochSecret, "external")
        val externalKeyPair = MlsCrypto.deriveHpkeKeyPair(externalSecret)
        val confirmationKey = MlsCrypto.deriveSecret(epochSecret, "confirm")
        val membershipKey = MlsCrypto.deriveSecret(epochSecret, "membership")
        val resumptionPsk = MlsCrypto.deriveSecret(epochSecret, "resumption")
        val epochAuthenticator = MlsCrypto.deriveSecret(epochSecret, "authentication")
        val initSecret = MlsCrypto.deriveSecret(epochSecret, "init")

        return MlsEpochSecrets(
            joinerSecret = joinerSecret,
            welcomeSecret = welcomeSecret,
            epochSecret = epochSecret.copyOf(),
            senderDataSecret = senderDataSecret,
            encryptionSecret = encryptionSecret,
            exporterSecret = exporterSecret,
            externalSecret = externalSecret,
            externalPublicKey = externalKeyPair.publicKey,
            externalPrivateKey = externalKeyPair.privateKey,
            confirmationKey = confirmationKey,
            membershipKey = membershipKey,
            resumptionPsk = resumptionPsk,
            epochAuthenticator = epochAuthenticator,
            initSecret = initSecret,
        )
    }

    /** RFC 9420 §8.4 PSK secret chaining over zero or more (PreSharedKeyID, pskBytes) entries. */
    fun computePskSecret(psks: List<Pair<MlsPreSharedKeyId, ByteArray>>): ByteArray {
        val zero = ByteArray(MlsCrypto.KDF_NH)
        if (psks.isEmpty()) return zero
        var pskSecret = zero
        val count = psks.size
        for (index in psks.indices) {
            val (id, pskValue) = psks[index]
            val pskExtracted = MlsCrypto.hkdfExtract(ByteArray(MlsCrypto.KDF_NH), pskValue)
            val labelBytes = MlsTlsCodec.encode {
                id.encode(this)
                writeUint16(index)
                writeUint16(count)
            }
            val pskInput = MlsCrypto.expandWithLabel(
                secret = pskExtracted,
                label = "derived psk",
                context = labelBytes,
                length = MlsCrypto.KDF_NH,
            )
            val next = MlsCrypto.hkdfExtract(pskInput, pskSecret)
            pskExtracted.fill(0)
            pskInput.fill(0)
            pskSecret.fill(0)
            pskSecret = next
        }
        return pskSecret
    }

    /** RFC 9420 §6.3.2 `sender_data_key` and `sender_data_nonce` from `sender_data_secret` + ciphertext sample. */
    fun senderDataKeyAndNonce(
        senderDataSecret: ByteArray,
        ciphertext: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val sampleLen = minOf(ciphertext.size, MlsCrypto.KDF_NH)
        val sample = ciphertext.copyOfRange(0, sampleLen)
        val key = MlsCrypto.expandWithLabel(senderDataSecret, "key", sample, MlsCrypto.AEAD_NK)
        val nonce = MlsCrypto.expandWithLabel(senderDataSecret, "nonce", sample, MlsCrypto.AEAD_NN)
        return key to nonce
    }

    /** RFC 9420 §8.5 `MLS-Exporter(Label, Context, Length)`. */
    fun mlsExporter(
        exporterSecret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray {
        val derived = MlsCrypto.deriveSecret(exporterSecret, label)
        val hashedContext = MlsCrypto.sha256(context)
        val out = MlsCrypto.expandWithLabel(derived, "exported", hashedContext, length)
        derived.fill(0)
        return out
    }

    /** RFC 9420 §6.1 `confirmation_tag = MAC(confirmation_key, confirmed_transcript_hash)`. */
    fun computeConfirmationTag(
        confirmationKey: ByteArray,
        confirmedTranscriptHash: ByteArray,
    ): ByteArray = MlsCrypto.hmacSha256(confirmationKey, confirmedTranscriptHash)

    /** RFC 9420 §8.2 `confirmed_transcript_hash_[epoch]`. */
    fun updateConfirmedTranscriptHash(
        prevInterimTranscriptHash: ByteArray,
        wireFormat: Int,
        framedContentBytes: ByteArray,
        signature: ByteArray,
    ): ByteArray {
        val input = MlsTlsCodec.encode {
            writeUint16(wireFormat)
            writeBytes(framedContentBytes)
            writeOpaqueVar(signature)
        }
        return MlsCrypto.sha256(prevInterimTranscriptHash, input)
    }

    /** RFC 9420 §8.2 `interim_transcript_hash_[epoch]`. */
    fun updateInterimTranscriptHash(
        confirmedTranscriptHash: ByteArray,
        confirmationTag: ByteArray,
    ): ByteArray {
        val input = MlsTlsCodec.encode {
            writeOpaqueVar(confirmationTag)
        }
        return MlsCrypto.sha256(confirmedTranscriptHash, input)
    }
}

/** Key + nonce pair derived for a specific sender generation from the RFC 9420 §9 Secret Tree. */
data class MlsGenerationKeyMaterial(
    val generation: Long,
    val key: ByteArray,
    val nonce: ByteArray,
) {
    fun zeroize() {
        key.fill(0)
        nonce.fill(0)
    }

    override fun equals(other: Any?): Boolean =
        other is MlsGenerationKeyMaterial &&
            generation == other.generation &&
            key.contentEquals(other.key) &&
            nonce.contentEquals(other.nonce)

    override fun hashCode(): Int {
        var res = generation.hashCode()
        res = 31 * res + key.contentHashCode()
        res = 31 * res + nonce.contentHashCode()
        return res
    }
}

/**
 * Stateful RFC 9420 §9 Secret Tree with forward-secrecy ratchet deletion, bounded out-of-order
 * tolerance, and strict single-use replay rejection for every `(leafIndex, isHandshake, generation)`.
 */
class MlsSecretTree(
    val leafCount: Int,
    encryptionSecret: ByteArray,
) {
    private val rootEncryptionSecret: ByteArray = encryptionSecret.copyOf()

    private class RatchetState(
        var nextGeneration: Long,
        var currentSecret: ByteArray,
        val skippedKeys: MutableMap<Long, Pair<ByteArray, ByteArray>> = mutableMapOf(),
    ) {
        fun zeroize() {
            currentSecret.fill(0)
            for ((k, n) in skippedKeys.values) {
                k.fill(0)
                n.fill(0)
            }
            skippedKeys.clear()
        }

        fun copyDeep(): RatchetState {
            val copiedSkipped = mutableMapOf<Long, Pair<ByteArray, ByteArray>>()
            for ((gen, pair) in skippedKeys) {
                copiedSkipped[gen] = pair.first.copyOf() to pair.second.copyOf()
            }
            return RatchetState(
                nextGeneration = nextGeneration,
                currentSecret = currentSecret.copyOf(),
                skippedKeys = copiedSkipped,
            )
        }
    }

    private data class RatchetKey(val leafIndex: Int, val isHandshake: Boolean)

    private val ratchets = mutableMapOf<RatchetKey, RatchetState>()

    init {
        require(leafCount > 0 && (leafCount and (leafCount - 1)) == 0) {
            "SecretTree leafCount must be a positive power of two: $leafCount"
        }
        require(encryptionSecret.size == MlsCrypto.KDF_NH) {
            "encryptionSecret must be ${MlsCrypto.KDF_NH} bytes"
        }
    }

    /** Allocates and returns the next unused `(generation, key, nonce)` for sending, advancing & zeroizing. */
    fun nextSendKeyAndNonce(leafIndex: Int, isHandshake: Boolean): MlsGenerationKeyMaterial {
        validateLeafIndex(leafIndex)
        val state = getOrCreateRatchet(leafIndex, isHandshake)
        val gen = state.nextGeneration
        if (gen > MAX_GENERATION) {
            throw MlsCryptoException("Ratchet generation exhausted for leaf $leafIndex")
        }
        val key = MlsCrypto.deriveTreeSecret(state.currentSecret, "key", gen, MlsCrypto.AEAD_NK)
        val nonce = MlsCrypto.deriveTreeSecret(state.currentSecret, "nonce", gen, MlsCrypto.AEAD_NN)
        val nextSecret = MlsCrypto.deriveTreeSecret(state.currentSecret, "secret", gen, MlsCrypto.KDF_NH)
        state.currentSecret.fill(0)
        state.currentSecret = nextSecret
        state.nextGeneration = gen + 1L
        return MlsGenerationKeyMaterial(gen, key, nonce)
    }

    /**
     * Derives `(key, nonce)` for incoming message [generation] WITHOUT mutating ratchet state.
     * Enforces strict replay rejection and bounded forward window checks. Call
     * [markReceiveGenerationConsumed] ONLY after AEAD decryption and signature verification succeed,
     * preventing a single bit-flipped byte beyond the 32-byte sender_data sample from burning a generation.
     */
    fun peekReceiveKeyAndNonce(
        leafIndex: Int,
        isHandshake: Boolean,
        generation: Long,
    ): MlsGenerationKeyMaterial {
        validateLeafIndex(leafIndex)
        if (generation < 0L || generation > MAX_GENERATION) {
            throw MlsCryptoException("Invalid generation value: $generation")
        }
        val state = getOrCreateRatchet(leafIndex, isHandshake)
        if (generation < state.nextGeneration) {
            val stashed = state.skippedKeys[generation]
                ?: throw MlsReplayException(
                    "Replayed or expired generation $generation for leaf $leafIndex (watermark=${state.nextGeneration})"
                )
            return MlsGenerationKeyMaterial(generation, stashed.first.copyOf(), stashed.second.copyOf())
        }
        val distance = generation - state.nextGeneration
        if (distance > MAX_FORWARD_WINDOW) {
            throw MlsCryptoException(
                "Generation jump $distance exceeds forward window $MAX_FORWARD_WINDOW for leaf $leafIndex"
            )
        }
        var curSecret = state.currentSecret.copyOf()
        var g = state.nextGeneration
        while (g < generation) {
            val nextSecret = MlsCrypto.deriveTreeSecret(curSecret, "secret", g, MlsCrypto.KDF_NH)
            curSecret.fill(0)
            curSecret = nextSecret
            g++
        }
        val key = MlsCrypto.deriveTreeSecret(curSecret, "key", generation, MlsCrypto.AEAD_NK)
        val nonce = MlsCrypto.deriveTreeSecret(curSecret, "nonce", generation, MlsCrypto.AEAD_NN)
        curSecret.fill(0)
        return MlsGenerationKeyMaterial(generation, key, nonce)
    }

    /**
     * Commits consumption of [generation] after AEAD + signature verification succeeded,
     * advancing the ratchet and zeroizing consumed secrets for forward secrecy.
     */
    fun markReceiveGenerationConsumed(
        leafIndex: Int,
        isHandshake: Boolean,
        generation: Long,
    ) {
        val consumed = consumeReceiveKeyAndNonce(leafIndex, isHandshake, generation)
        consumed.zeroize()
    }

    /**
     * Derives and consumes the `(key, nonce)` for incoming message [generation].
     * Enforces strict replay rejection: a consumed generation can never be retrieved twice.
     * Supports bounded out-of-order delivery up to [MAX_FORWARD_WINDOW] generations ahead.
     */
    fun consumeReceiveKeyAndNonce(
        leafIndex: Int,
        isHandshake: Boolean,
        generation: Long,
    ): MlsGenerationKeyMaterial {
        validateLeafIndex(leafIndex)
        if (generation < 0L || generation > MAX_GENERATION) {
            throw MlsCryptoException("Invalid generation value: $generation")
        }
        val state = getOrCreateRatchet(leafIndex, isHandshake)

        // Already-skipped out-of-order generation: consume once and delete immediately.
        if (generation < state.nextGeneration) {
            val stashed = state.skippedKeys.remove(generation)
                ?: throw MlsReplayException(
                    "Replayed or expired generation $generation for leaf $leafIndex (watermark=${state.nextGeneration})"
                )
            return MlsGenerationKeyMaterial(generation, stashed.first, stashed.second)
        }

        val distance = generation - state.nextGeneration
        if (distance > MAX_FORWARD_WINDOW) {
            throw MlsCryptoException(
                "Generation jump $distance exceeds forward window $MAX_FORWARD_WINDOW for leaf $leafIndex"
            )
        }

        // Advance ratchet, caching intermediate out-of-order keys while zeroizing intermediate secrets.
        while (state.nextGeneration < generation) {
            val g = state.nextGeneration
            val skippedKey = MlsCrypto.deriveTreeSecret(state.currentSecret, "key", g, MlsCrypto.AEAD_NK)
            val skippedNonce = MlsCrypto.deriveTreeSecret(state.currentSecret, "nonce", g, MlsCrypto.AEAD_NN)
            val nextSecret = MlsCrypto.deriveTreeSecret(state.currentSecret, "secret", g, MlsCrypto.KDF_NH)
            state.currentSecret.fill(0)
            state.currentSecret = nextSecret
            state.skippedKeys[g] = skippedKey to skippedNonce
            state.nextGeneration = g + 1L
            enforceSkippedCap(state)
        }

        // Now state.nextGeneration == generation: derive, advance, and zeroize old ratchet secret.
        val key = MlsCrypto.deriveTreeSecret(state.currentSecret, "key", generation, MlsCrypto.AEAD_NK)
        val nonce = MlsCrypto.deriveTreeSecret(state.currentSecret, "nonce", generation, MlsCrypto.AEAD_NN)
        val nextSecret = MlsCrypto.deriveTreeSecret(state.currentSecret, "secret", generation, MlsCrypto.KDF_NH)
        state.currentSecret.fill(0)
        state.currentSecret = nextSecret
        state.nextGeneration = generation + 1L
        return MlsGenerationKeyMaterial(generation, key, nonce)
    }

    /** Zeroizes all in-memory secrets, ratchet states, and cached out-of-order keys. */
    fun zeroize() {
        rootEncryptionSecret.fill(0)
        for (state in ratchets.values) {
            state.zeroize()
        }
        ratchets.clear()
    }

    /** Creates an independent deep copy (used when staging a pending Commit snapshot). */
    fun copyDeep(): MlsSecretTree {
        val copy = MlsSecretTree(leafCount, rootEncryptionSecret)
        for ((k, v) in ratchets) {
            copy.ratchets[k] = v.copyDeep()
        }
        return copy
    }

    fun encode(writer: MlsTlsWriter) {
        writer.writeUint32(leafCount)
        writer.writeOpaqueVar(rootEncryptionSecret)
        writer.writeUint32(ratchets.size)
        for ((key, state) in ratchets) {
            writer.writeUint32(key.leafIndex)
            writer.writeUint8(if (key.isHandshake) 1 else 0)
            writer.writeUint64(state.nextGeneration)
            writer.writeOpaqueVar(state.currentSecret)
            writer.writeUint32(state.skippedKeys.size)
            for ((gen, pair) in state.skippedKeys) {
                writer.writeUint64(gen)
                writer.writeOpaqueVar(pair.first)
                writer.writeOpaqueVar(pair.second)
            }
        }
    }

    private fun getOrCreateRatchet(leafIndex: Int, isHandshake: Boolean): RatchetState {
        val key = RatchetKey(leafIndex, isHandshake)
        return ratchets.getOrPut(key) {
            val leafSecret = deriveLeafSecret(rootEncryptionSecret, leafCount, leafIndex)
            val label = if (isHandshake) "handshake" else "application"
            val ratchetRoot = MlsCrypto.expandWithLabel(leafSecret, label, ByteArray(0), MlsCrypto.KDF_NH)
            leafSecret.fill(0)
            RatchetState(nextGeneration = 0L, currentSecret = ratchetRoot)
        }
    }

    private fun enforceSkippedCap(state: RatchetState) {
        while (state.skippedKeys.size > MAX_SKIPPED_KEYS_PER_RATCHET) {
            val oldestGen = state.skippedKeys.keys.minOrNull() ?: break
            val removed = state.skippedKeys.remove(oldestGen)
            removed?.first?.fill(0)
            removed?.second?.fill(0)
        }
    }

    private fun validateLeafIndex(leafIndex: Int) {
        if (leafIndex !in 0 until leafCount) {
            throw MlsCryptoException("SecretTree leafIndex $leafIndex out of range [0, $leafCount)")
        }
    }

    companion object {
        const val MAX_FORWARD_WINDOW: Long = 1_000L
        const val MAX_SKIPPED_KEYS_PER_RATCHET: Int = 1_000
        const val MAX_GENERATION: Long = 0xFFFF_FFFFL

        private val LEFT_BYTES = "left".encodeToByteArray()
        private val RIGHT_BYTES = "right".encodeToByteArray()

        /** RFC 9420 §9: derives leaf node secret by descending from root encryption_secret. */
        fun deriveLeafSecret(
            encryptionSecret: ByteArray,
            leafCount: Int,
            leafIndex: Int,
        ): ByteArray {
            require(leafCount > 0 && (leafCount and (leafCount - 1)) == 0) {
                "leafCount must be a positive power of two: $leafCount"
            }
            require(leafIndex in 0 until leafCount) {
                "leafIndex $leafIndex out of range [0, $leafCount)"
            }
            val targetNode = MlsTreeMath.leafToNode(leafIndex)
            var currentNode = MlsTreeMath.root(leafCount)
            var currentSecret = encryptionSecret.copyOf()
            while (currentNode != targetNode) {
                val (nextNode, labelContext) = if (targetNode < currentNode) {
                    MlsTreeMath.left(currentNode) to LEFT_BYTES
                } else {
                    MlsTreeMath.right(currentNode) to RIGHT_BYTES
                }
                val nextSecret = MlsCrypto.expandWithLabel(
                    secret = currentSecret,
                    label = "tree",
                    context = labelContext,
                    length = MlsCrypto.KDF_NH,
                )
                currentSecret.fill(0)
                currentSecret = nextSecret
                currentNode = nextNode
            }
            return currentSecret
        }

        /** Stateless derivation of `(key, nonce)` for a specific `(leafIndex, isHandshake, generation)`. */
        fun deriveGenerationKeyAndNonce(
            encryptionSecret: ByteArray,
            leafCount: Int,
            leafIndex: Int,
            isHandshake: Boolean,
            targetGeneration: Long,
        ): MlsGenerationKeyMaterial {
            require(targetGeneration in 0L..MAX_GENERATION) {
                "targetGeneration out of uint32 range: $targetGeneration"
            }
            val leafSecret = deriveLeafSecret(encryptionSecret, leafCount, leafIndex)
            val label = if (isHandshake) "handshake" else "application"
            var secret = MlsCrypto.expandWithLabel(leafSecret, label, ByteArray(0), MlsCrypto.KDF_NH)
            leafSecret.fill(0)
            var gen = 0L
            while (gen < targetGeneration) {
                val next = MlsCrypto.deriveTreeSecret(secret, "secret", gen, MlsCrypto.KDF_NH)
                secret.fill(0)
                secret = next
                gen++
            }
            val key = MlsCrypto.deriveTreeSecret(secret, "key", targetGeneration, MlsCrypto.AEAD_NK)
            val nonce = MlsCrypto.deriveTreeSecret(secret, "nonce", targetGeneration, MlsCrypto.AEAD_NN)
            secret.fill(0)
            return MlsGenerationKeyMaterial(targetGeneration, key, nonce)
        }

        fun decode(reader: MlsTlsReader): MlsSecretTree {
            val leafCount = reader.readUint32Int()
            val encSecret = reader.readOpaqueVar()
            val tree = MlsSecretTree(leafCount, encSecret)
            val ratchetCount = reader.readUint32Int()
            if (ratchetCount > leafCount * 2 + 4) {
                throw MlsCodecException("Unreasonable ratchet count $ratchetCount for leafCount $leafCount")
            }
            repeat(ratchetCount) {
                val leafIndex = reader.readUint32Int()
                val isHandshake = when (val flag = reader.readUint8()) {
                    0 -> false
                    1 -> true
                    else -> throw MlsCodecException("Invalid ratchet handshake flag: $flag")
                }
                val nextGen = reader.readUint64()
                val secret = reader.readOpaqueVar()
                val skippedCount = reader.readUint32Int()
                if (skippedCount > MAX_SKIPPED_KEYS_PER_RATCHET) {
                    throw MlsCodecException("Skipped key count exceeds limit: $skippedCount")
                }
                val skipped = mutableMapOf<Long, Pair<ByteArray, ByteArray>>()
                repeat(skippedCount) {
                    val g = reader.readUint64()
                    val k = reader.readOpaqueVar()
                    val n = reader.readOpaqueVar()
                    skipped[g] = k to n
                }
                tree.ratchets[RatchetKey(leafIndex, isHandshake)] = RatchetState(nextGen, secret, skipped)
            }
            return tree
        }
    }
}
