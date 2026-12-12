package io.lightrcs.transport

import android.util.Xml
import androidx.annotation.Keep
import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.provisioning.RcsProvisioningConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Credentials
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.helpers.DefaultHandler
import org.xmlpull.v1.XmlPullParser
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.StringReader
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.xml.XMLConstants
import javax.xml.parsers.SAXParserFactory

/**
 * E2EE file transfer descriptor transported inside an MLS ApplicationMessage with
 * `Content-Type: message/mls-rcs-file-info`.
 */
@Keep
@Serializable
data class MlsRcsFileInfo(
    val fileId: String,
    val downloadUrl: String,
    val fileName: String,
    val mimeType: String,
    val plaintextSizeBytes: Long,
    val ciphertextSizeBytes: Long,
    val aesKeyBase64Url: String,
    val ivBase64Url: String,
    val ciphertextSha256Hex: String,
    val plaintextSha256Hex: String,
    val durationMs: Long? = null,
    val validUntilEpochMs: Long? = null,
)

/** Standard GSMA `RCC.07` `application/vnd.gsma.rcs-ft-http+xml` descriptor. */
@Keep
@Serializable
data class GsmaFtHttpDescriptor(
    val downloadUrl: String,
    val fileName: String? = null,
    val mimeType: String? = null,
    val fileSizeBytes: Long? = null,
    val untilIso: String? = null,
)

@Keep
@Serializable
internal data class LabFtUploadResponse(
    val fileId: String? = null,
    val url: String? = null,
    val downloadUrl: String? = null,
    val validUntilEpochMs: Long? = null,
)

data class StreamCryptoStats(
    val plaintextBytes: Long,
    val ciphertextBytes: Long,
    val plaintextSha256Hex: String,
    val ciphertextSha256Hex: String,
)

/**
 * GSMA `RCC.07` streaming HTTP File Transfer client using OkHttp 5.3.2 over TLS 1.3 with
 * `64 KiB` chunked AES-256-GCM encryption/decryption (lightweight `org.bouncycastle.crypto.*`
 * APIs — never registers a JCA BC provider) and SHA-256 end-to-end integrity verification.
 */
class HttpFileTransferClient(
    private val mode: ProvisioningMode = ProvisioningMode.DOCKER_LAB,
    private val labCaPem: String? = null,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val httpClientOverride: OkHttpClient? = null,
) {
    companion object {
        const val STREAM_CHUNK_BYTES: Int = 64 * 1024
        const val MAX_FILE_SIZE_BYTES: Long = 104_857_600L
        const val AES_256_KEY_BYTES: Int = 32
        const val GCM_IV_BYTES: Int = 12
        const val GCM_TAG_BITS: Int = 128
        const val GCM_TAG_BYTES: Int = 16

        val SAFE_FILE_ID_REGEX: Regex = Regex("""^[A-Za-z0-9_-]{1,64}$""")
        private val OCTET_STREAM = "application/octet-stream".toMediaType()
        private val DOCTYPE_OR_ENTITY_REGEX = Regex("""<!\s*(?:DOCTYPE|ENTITY)\b""", RegexOption.IGNORE_CASE)
        private val json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
        }

        fun isValidFileId(fileId: String): Boolean = SAFE_FILE_ID_REGEX.matches(fileId)

        /**
         * Validates that [downloadUrl] and [configuredFtUri] are both HTTPS URLs and checks
         * exact `(scheme, host, port)` origin equality. Fails closed unless [allowExternalOrigin]
         * is explicitly `true`; callers MUST still withhold Basic Auth when `isSameOrigin == false`.
         */
        internal fun validateDownloadOrigin(
            downloadUrl: String,
            configuredFtUri: String,
            allowExternalOrigin: Boolean = false,
        ): Pair<HttpUrl, Boolean> {
            val parsedDownload = downloadUrl.toHttpUrlOrNull()
                ?: throw SecurityException("HTTP-FT download URL is malformed")
            if (!parsedDownload.isHttps) {
                throw SecurityException("HTTP-FT download URL must use HTTPS")
            }
            val parsedConfigured = configuredFtUri.toHttpUrlOrNull()
                ?: throw SecurityException("Configured ftHttpCsUri is malformed")
            if (!parsedConfigured.isHttps) {
                throw SecurityException("Configured ftHttpCsUri must use HTTPS")
            }
            val sameOrigin = parsedDownload.scheme.equals(parsedConfigured.scheme, ignoreCase = true) &&
                parsedDownload.host.equals(parsedConfigured.host, ignoreCase = true) &&
                parsedDownload.port == parsedConfigured.port
            if (!sameOrigin && !allowExternalOrigin) {
                throw SecurityException(
                    "HTTP-FT download URL origin (${parsedDownload.host}:${parsedDownload.port}) " +
                        "does not match configured ftHttpCsUri origin (${parsedConfigured.host}:${parsedConfigured.port})",
                )
            }
            return parsedDownload to sameOrigin
        }

        internal fun validateSafeDestination(
            destinationFile: File,
            allowedRootDir: File?,
        ): Pair<File, File> {
            val root = allowedRootDir
                ?: throw SecurityException("HTTP-FT destination allowedRootDir is required")
            val canonicalRoot = root.canonicalFile
            val canonicalDest = destinationFile.canonicalFile
            val canonicalParent = canonicalDest.parentFile
                ?: throw SecurityException("HTTP-FT destination parent directory is missing")
            val rootPrefix = if (canonicalRoot.path.endsWith(File.separator)) {
                canonicalRoot.path
            } else {
                canonicalRoot.path + File.separator
            }
            if (!canonicalDest.path.startsWith(rootPrefix)) {
                throw SecurityException("HTTP-FT destination path escapes allowed root directory")
            }
            return canonicalDest to canonicalParent
        }

        fun encodeMlsFileInfo(info: MlsRcsFileInfo): ByteArray =
            json.encodeToString(MlsRcsFileInfo.serializer(), info).toByteArray(Charsets.UTF_8)

        fun decodeMlsFileInfo(bytes: ByteArray): MlsRcsFileInfo? =
            runCatching {
                if (bytes.isEmpty() || bytes.size > 64 * 1024) return null
                val parsed = json.decodeFromString(MlsRcsFileInfo.serializer(), String(bytes, Charsets.UTF_8))
                if (!parsed.downloadUrl.startsWith("https://", ignoreCase = true)) return null
                parsed
            }.getOrNull()

        /**
         * Streaming `64 KiB` AES-256-GCM encryption with simultaneous plaintext + ciphertext
         * SHA-256 digest computation (constant ~`128 KiB` memory regardless of media size).
         */
        fun encryptStream(
            input: InputStream,
            output: OutputStream,
            key: ByteArray,
            iv: ByteArray,
            aad: ByteArray = ByteArray(0),
            maxPlaintextBytes: Long = MAX_FILE_SIZE_BYTES,
        ): StreamCryptoStats {
            require(key.size == AES_256_KEY_BYTES) { "Expected $AES_256_KEY_BYTES-byte AES-256 key" }
            require(iv.size == GCM_IV_BYTES) { "Expected $GCM_IV_BYTES-byte GCM IV" }

            val gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
            gcm.init(true, AEADParameters(KeyParameter(key), GCM_TAG_BITS, iv, aad))

            val plainDigest = SHA256Digest()
            val cipherDigest = SHA256Digest()
            val inBuf = ByteArray(STREAM_CHUNK_BYTES)
            val outBuf = ByteArray(STREAM_CHUNK_BYTES + 64)

            var totalPlain = 0L
            var totalCipher = 0L
            while (true) {
                val read = input.read(inBuf)
                if (read <= 0) break
                totalPlain += read.toLong()
                if (totalPlain > maxPlaintextBytes) {
                    throw IOException("Plaintext file exceeds $maxPlaintextBytes-byte limit")
                }
                plainDigest.update(inBuf, 0, read)
                val produced = gcm.processBytes(inBuf, 0, read, outBuf, 0)
                if (produced > 0) {
                    cipherDigest.update(outBuf, 0, produced)
                    output.write(outBuf, 0, produced)
                    totalCipher += produced.toLong()
                }
            }

            val finalBuf = ByteArray(gcm.getOutputSize(0).coerceAtLeast(GCM_TAG_BYTES + 16))
            val finalLen = try {
                gcm.doFinal(finalBuf, 0)
            } catch (e: InvalidCipherTextException) {
                throw IOException("Streaming AES-GCM finalization failed", e)
            }
            if (finalLen > 0) {
                cipherDigest.update(finalBuf, 0, finalLen)
                output.write(finalBuf, 0, finalLen)
                totalCipher += finalLen.toLong()
            }
            output.flush()

            return StreamCryptoStats(
                plaintextBytes = totalPlain,
                ciphertextBytes = totalCipher,
                plaintextSha256Hex = finishDigestHex(plainDigest),
                ciphertextSha256Hex = finishDigestHex(cipherDigest),
            )
        }

        /**
         * Streaming `64 KiB` AES-256-GCM decryption verifying authentication tag AND optional
         * ciphertext/plaintext SHA-256 hashes.
         */
        fun decryptStream(
            input: InputStream,
            output: OutputStream,
            key: ByteArray,
            iv: ByteArray,
            expectedCiphertextSha256Hex: String? = null,
            expectedPlaintextSha256Hex: String? = null,
            aad: ByteArray = ByteArray(0),
            maxCiphertextBytes: Long = MAX_FILE_SIZE_BYTES + GCM_TAG_BYTES,
        ): StreamCryptoStats {
            require(key.size == AES_256_KEY_BYTES) { "Expected $AES_256_KEY_BYTES-byte AES-256 key" }
            require(iv.size == GCM_IV_BYTES) { "Expected $GCM_IV_BYTES-byte GCM IV" }

            val gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
            gcm.init(false, AEADParameters(KeyParameter(key), GCM_TAG_BITS, iv, aad))

            val plainDigest = SHA256Digest()
            val cipherDigest = SHA256Digest()
            val inBuf = ByteArray(STREAM_CHUNK_BYTES)
            val outBuf = ByteArray(STREAM_CHUNK_BYTES + 64)

            var totalCipher = 0L
            var totalPlain = 0L
            while (true) {
                val read = input.read(inBuf)
                if (read <= 0) break
                totalCipher += read.toLong()
                if (totalCipher > maxCiphertextBytes) {
                    throw IOException("Ciphertext stream exceeds $maxCiphertextBytes-byte limit")
                }
                cipherDigest.update(inBuf, 0, read)
                val produced = gcm.processBytes(inBuf, 0, read, outBuf, 0)
                if (produced > 0) {
                    plainDigest.update(outBuf, 0, produced)
                    output.write(outBuf, 0, produced)
                    totalPlain += produced.toLong()
                }
            }

            if (totalCipher < GCM_TAG_BYTES) {
                throw IOException("Truncated encrypted payload ($totalCipher bytes)")
            }

            val finalBuf = ByteArray(gcm.getOutputSize(0).coerceAtLeast(64))
            val finalLen = try {
                gcm.doFinal(finalBuf, 0)
            } catch (e: InvalidCipherTextException) {
                throw IOException("AES-256-GCM authentication tag verification failed", e)
            }
            if (finalLen > 0) {
                plainDigest.update(finalBuf, 0, finalLen)
                output.write(finalBuf, 0, finalLen)
                totalPlain += finalLen.toLong()
            }
            output.flush()

            val actualCipherSha = finishDigestHex(cipherDigest)
            val actualPlainSha = finishDigestHex(plainDigest)
            if (expectedCiphertextSha256Hex != null &&
                !actualCipherSha.equals(expectedCiphertextSha256Hex.trim(), ignoreCase = true)
            ) {
                throw IOException("Ciphertext SHA-256 integrity mismatch")
            }
            if (expectedPlaintextSha256Hex != null &&
                !actualPlainSha.equals(expectedPlaintextSha256Hex.trim(), ignoreCase = true)
            ) {
                throw IOException("Plaintext SHA-256 integrity mismatch")
            }

            return StreamCryptoStats(
                plaintextBytes = totalPlain,
                ciphertextBytes = totalCipher,
                plaintextSha256Hex = actualPlainSha,
                ciphertextSha256Hex = actualCipherSha,
            )
        }

        /** Parses GSMA `RCC.07` `application/vnd.gsma.rcs-ft-http+xml` safely (XXE disabled). */
        fun parseGsmaFtHttpXml(
            xml: String,
            pullParserProvider: () -> XmlPullParser? = { runCatching { Xml.newPullParser() }.getOrNull() },
        ): GsmaFtHttpDescriptor? {
            val cleaned = xml.trimStart('\uFEFF', ' ', '\t', '\r', '\n')
            if (cleaned.isBlank() || cleaned.length > 64 * 1024) return null
            if (DOCTYPE_OR_ENTITY_REGEX.containsMatchIn(cleaned)) return null

            var inPrimaryFileInfo = false
            var downloadUrl: String? = null
            var untilIso: String? = null
            var fileName: String? = null
            var mimeType: String? = null
            var fileSizeBytes: Long? = null

            val ok = runCatching {
                val pull = pullParserProvider()
                if (pull != null) {
                    runCatching { pull.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false) }
                    runCatching { pull.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, false) }
                    pull.setInput(StringReader(cleaned))
                    var currentTag: String? = null
                    val textBuf = StringBuilder()
                    var ev = pull.eventType
                    while (ev != XmlPullParser.END_DOCUMENT) {
                        when (ev) {
                            XmlPullParser.DOCDECL -> error("DOCTYPE rejected")
                            XmlPullParser.START_TAG -> {
                                val local = pull.name.substringAfterLast(':').lowercase()
                                currentTag = local
                                textBuf.setLength(0)
                                if (local == "file-info") {
                                    val typeAttr = pull.getAttributeValue(null, "type")
                                    inPrimaryFileInfo = typeAttr == null || typeAttr.equals("file", ignoreCase = true)
                                } else if (local == "data" && inPrimaryFileInfo) {
                                    downloadUrl = pull.getAttributeValue(null, "url")?.trim()
                                    untilIso = pull.getAttributeValue(null, "until")?.trim()
                                }
                            }
                            XmlPullParser.TEXT -> textBuf.append(pull.text)
                            XmlPullParser.END_TAG -> {
                                val local = pull.name.substringAfterLast(':').lowercase()
                                if (inPrimaryFileInfo && currentTag == local) {
                                    when (local) {
                                        "file-size" -> fileSizeBytes = textBuf.toString().trim().toLongOrNull()
                                        "file-name" -> fileName = textBuf.toString().trim().takeIf { it.isNotEmpty() }
                                        "content-type" -> mimeType = textBuf.toString().trim().takeIf { it.isNotEmpty() }
                                    }
                                }
                                if (local == "file-info") inPrimaryFileInfo = false
                                currentTag = null
                            }
                        }
                        ev = pull.nextToken()
                    }
                } else {
                    val factory = SAXParserFactory.newInstance()
                    factory.isNamespaceAware = false
                    factory.isValidating = false
                    runCatching { factory.isXIncludeAware = false }
                    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                    factory.setFeature("http://xml.org/sax/features/external-general-entities", false)
                    factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
                    factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)

                    val textBuf = StringBuilder()
                    val handler = object : DefaultHandler() {
                        override fun resolveEntity(publicId: String?, systemId: String?): InputSource {
                            throw SAXException("External entities forbidden")
                        }

                        override fun startElement(uri: String?, localName: String?, qName: String, attributes: Attributes) {
                            val local = qName.substringAfterLast(':').lowercase()
                            textBuf.setLength(0)
                            if (local == "file-info") {
                                val typeAttr = attributes.getValue("type")
                                inPrimaryFileInfo = typeAttr == null || typeAttr.equals("file", ignoreCase = true)
                            } else if (local == "data" && inPrimaryFileInfo) {
                                downloadUrl = attributes.getValue("url")?.trim()
                                untilIso = attributes.getValue("until")?.trim()
                            }
                        }

                        override fun characters(ch: CharArray, start: Int, length: Int) {
                            textBuf.append(ch, start, length)
                        }

                        override fun endElement(uri: String?, localName: String?, qName: String) {
                            val local = qName.substringAfterLast(':').lowercase()
                            if (inPrimaryFileInfo) {
                                when (local) {
                                    "file-size" -> fileSizeBytes = textBuf.toString().trim().toLongOrNull()
                                    "file-name" -> fileName = textBuf.toString().trim().takeIf { it.isNotEmpty() }
                                    "content-type" -> mimeType = textBuf.toString().trim().takeIf { it.isNotEmpty() }
                                }
                            }
                            if (local == "file-info") inPrimaryFileInfo = false
                        }
                    }
                    factory.newSAXParser().parse(InputSource(StringReader(cleaned)), handler)
                }
                true
            }.getOrDefault(false)

            val url = downloadUrl?.takeIf { ok && it.startsWith("https://", ignoreCase = true) } ?: return null
            return GsmaFtHttpDescriptor(
                downloadUrl = url,
                fileName = fileName,
                mimeType = mimeType,
                fileSizeBytes = fileSizeBytes,
                untilIso = untilIso,
            )
        }

        private fun finishDigestHex(digest: SHA256Digest): String {
            val out = ByteArray(digest.digestSize)
            digest.doFinal(out, 0)
            val chars = CharArray(out.size * 2)
            val hex = "0123456789abcdef"
            for (i in out.indices) {
                val b = out[i].toInt() and 0xFF
                chars[i * 2] = hex[b ushr 4]
                chars[i * 2 + 1] = hex[b and 0x0F]
            }
            return String(chars)
        }
    }

    private val client: OkHttpClient by lazy {
        val base = httpClientOverride ?: TlsSocketFactory.buildOkHttpClient(
            TlsConfig(mode = mode, labCaPem = labCaPem),
        )
        // Always disable redirects on HTTP-FT clients so 3xx responses cannot SSRF or forward Basic Auth.
        base.newBuilder()
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }

    private val b64UrlEncoder = Base64.getUrlEncoder().withoutPadding()
    private val b64UrlDecoder = Base64.getUrlDecoder()

    /**
     * Encrypts [sourceFile] in `64 KiB` AES-256-GCM chunks to a staging file, uploads the
     * ciphertext to [config.ftHttpCsUri] over TLS 1.3, and returns an [MlsRcsFileInfo] descriptor
     * ready to be sent inside an MLS ApplicationMessage.
     */
    suspend fun uploadEncrypted(
        config: RcsProvisioningConfig,
        sourceFile: File,
        fileName: String,
        mimeType: String,
        stagingDir: File,
        durationMs: Long? = null,
    ): Result<MlsRcsFileInfo> = withContext(Dispatchers.IO) {
        runCatching {
            val parsedUploadUrl = config.ftHttpCsUri.toHttpUrlOrNull()
                ?: throw SecurityException("HTTP-FT upload URI is malformed")
            if (!parsedUploadUrl.isHttps) {
                throw SecurityException("HTTP-FT upload URI must use HTTPS")
            }
            require(sourceFile.isFile) { "Source attachment does not exist: ${sourceFile.name}" }
            val maxSize = minOf(config.maxFileSizeBytes, MAX_FILE_SIZE_BYTES)
            require(sourceFile.length() <= maxSize) {
                "Attachment exceeds maximum size limit ($maxSize bytes)"
            }

            stagingDir.mkdirs()
            val fileId = UUID.randomUUID().toString()
            val aesKey = ByteArray(AES_256_KEY_BYTES).also { secureRandom.nextBytes(it) }
            val iv = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
            val tempEncrypted = File.createTempFile(".ft-up-", ".tmp", stagingDir)

            try {
                val stats = sourceFile.inputStream().use { input ->
                    tempEncrypted.outputStream().use { output ->
                        encryptStream(
                            input = input,
                            output = output,
                            key = aesKey,
                            iv = iv,
                            maxPlaintextBytes = maxSize,
                        )
                    }
                }

                val reqBuilder = Request.Builder()
                    .url(parsedUploadUrl)
                    .post(tempEncrypted.asRequestBody(OCTET_STREAM))
                    .header("X-RCS-File-Id", fileId)
                    .header("X-RCS-Ciphertext-SHA256", stats.ciphertextSha256Hex)
                    .header("Accept", "application/json, ${CpimImdnCodec.CONTENT_TYPE_FT_HTTP_XML}, application/xml")

                if (!config.ftHttpCsUser.isNullOrBlank() && !config.ftHttpCsPwd.isNullOrEmpty()) {
                    reqBuilder.header("Authorization", Credentials.basic(config.ftHttpCsUser, config.ftHttpCsPwd))
                }

                client.newCall(reqBuilder.build()).execute().use { response ->
                    if (!response.isSuccessful) {
                        throw IOException("HTTP-FT upload failed with HTTP ${response.code}")
                    }
                    val respText = response.body.string().trim()
                    val (downloadUrl, validUntilMs, serverFileId) = parseUploadResponse(
                        respText = respText,
                        locationHeader = response.header("Location"),
                        fallbackFileId = fileId,
                    )

                    MlsRcsFileInfo(
                        fileId = serverFileId,
                        downloadUrl = downloadUrl,
                        fileName = fileName,
                        mimeType = mimeType,
                        plaintextSizeBytes = stats.plaintextBytes,
                        ciphertextSizeBytes = stats.ciphertextBytes,
                        aesKeyBase64Url = b64UrlEncoder.encodeToString(aesKey),
                        ivBase64Url = b64UrlEncoder.encodeToString(iv),
                        ciphertextSha256Hex = stats.ciphertextSha256Hex,
                        plaintextSha256Hex = stats.plaintextSha256Hex,
                        durationMs = durationMs,
                        validUntilEpochMs = validUntilMs,
                    )
                }
            } finally {
                aesKey.fill(0)
                tempEncrypted.delete()
            }
        }
    }

    /**
     * Downloads an encrypted attachment from [fileInfo.downloadUrl], decrypts in `64 KiB` chunks
     * while verifying the AES-256-GCM tag and SHA-256 digests, and atomically commits
     * [destinationFile] only after full verification succeeds.
     *
     * Security invariants:
     * - Strictly validates [fileInfo.fileId] against [SAFE_FILE_ID_REGEX] and never interpolates
     *   untrusted identifiers into temp file names.
     * - Enforces canonical path containment of [destinationFile] inside [allowedRootDir].
     * - Enforces HTTPS and exact `(scheme, host, port)` origin equality with [config.ftHttpCsUri]
     *   unless [allowExternalOrigin] is explicitly `true`.
     * - Attaches `Authorization: Basic` ONLY when the exact origin matches [config.ftHttpCsUri],
     *   and never follows HTTP redirects.
     */
    suspend fun downloadAndDecrypt(
        config: RcsProvisioningConfig,
        fileInfo: MlsRcsFileInfo,
        destinationFile: File,
        allowedRootDir: File? = destinationFile.parentFile,
        allowExternalOrigin: Boolean = false,
    ): Result<File> = withContext(Dispatchers.IO) {
        runCatching {
            if (!isValidFileId(fileInfo.fileId)) {
                throw SecurityException("Untrusted HTTP-FT fileId failed strict validation")
            }
            val (downloadUrl, isSameOrigin) = validateDownloadOrigin(
                downloadUrl = fileInfo.downloadUrl,
                configuredFtUri = config.ftHttpCsUri,
                allowExternalOrigin = allowExternalOrigin,
            )
            val (canonicalDest, canonicalParent) = validateSafeDestination(
                destinationFile = destinationFile,
                allowedRootDir = allowedRootDir,
            )

            val aesKey = b64UrlDecoder.decode(fileInfo.aesKeyBase64Url)
            val iv = b64UrlDecoder.decode(fileInfo.ivBase64Url)
            canonicalParent.mkdirs()
            val tempPlain = File.createTempFile(".ft-dl-", ".tmp", canonicalParent)

            try {
                val reqBuilder = Request.Builder()
                    .url(downloadUrl)
                    .get()
                if (isSameOrigin &&
                    !config.ftHttpCsUser.isNullOrBlank() &&
                    !config.ftHttpCsPwd.isNullOrEmpty()
                ) {
                    reqBuilder.header("Authorization", Credentials.basic(config.ftHttpCsUser, config.ftHttpCsPwd))
                }

                client.newCall(reqBuilder.build()).execute().use { response ->
                    if (response.isRedirect) {
                        throw SecurityException("HTTP-FT download redirect (${response.code}) is forbidden")
                    }
                    if (!response.isSuccessful) {
                        throw IOException("HTTP-FT download failed with HTTP ${response.code}")
                    }
                    val maxCipher = minOf(config.maxFileSizeBytes, MAX_FILE_SIZE_BYTES) + GCM_TAG_BYTES
                    response.body.byteStream().use { input ->
                        tempPlain.outputStream().use { output ->
                            decryptStream(
                                input = input,
                                output = output,
                                key = aesKey,
                                iv = iv,
                                expectedCiphertextSha256Hex = fileInfo.ciphertextSha256Hex,
                                expectedPlaintextSha256Hex = fileInfo.plaintextSha256Hex,
                                maxCiphertextBytes = maxCipher,
                            )
                        }
                    }
                }

                try {
                    Files.move(
                        tempPlain.toPath(),
                        canonicalDest.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE,
                    )
                } catch (_: IOException) {
                    Files.move(
                        tempPlain.toPath(),
                        canonicalDest.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                }
                canonicalDest
            } finally {
                aesKey.fill(0)
                if (tempPlain.exists()) tempPlain.delete()
            }
        }
    }

    private fun parseUploadResponse(
        respText: String,
        locationHeader: String?,
        fallbackFileId: String,
    ): Triple<String, Long?, String> {
        if (respText.startsWith("{")) {
            val parsed = json.decodeFromString(LabFtUploadResponse.serializer(), respText)
            val url = parsed.downloadUrl ?: parsed.url ?: locationHeader
            if (!url.isNullOrBlank() && url.startsWith("https://", ignoreCase = true)) {
                val safeId = parsed.fileId?.takeIf { isValidFileId(it) } ?: fallbackFileId
                return Triple(url, parsed.validUntilEpochMs, safeId)
            }
        }
        if (respText.startsWith("<")) {
            val xmlDesc = parseGsmaFtHttpXml(respText)
            if (xmlDesc != null) {
                val validUntil = xmlDesc.untilIso?.let { CpimImdnCodec.parseIsoUtcToEpochMs(it) }
                return Triple(xmlDesc.downloadUrl, validUntil, fallbackFileId)
            }
        }
        if (!locationHeader.isNullOrBlank() && locationHeader.startsWith("https://", ignoreCase = true)) {
            return Triple(locationHeader, null, fallbackFileId)
        }
        throw IOException("HTTP-FT upload server response missing HTTPS download URL")
    }
}
