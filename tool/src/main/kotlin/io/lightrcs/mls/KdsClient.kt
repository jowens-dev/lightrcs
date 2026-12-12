package io.lightrcs.mls

import androidx.annotation.Keep
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.Base64
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Exception thrown on HTTP, network, or serialization failures talking to the GSMA `RCC.16`
 * Key Distribution Service (KDS).
 */
open class KdsException(
    val httpCode: Int?,
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

/**
 * Thrown when KDS/Focus returns HTTP `409 Conflict` for a Commit/Welcome upload, signaling
 * an MLS epoch race that the caller must recover from via [MlsEngine.rollbackPendingCommit].
 */
class KdsEpochConflictException(
    val currentEpoch: Long?,
    message: String,
) : KdsException(409, message)

@Keep
@Serializable
data class KdsUploadKeyPackagesRequest(
    val sipUri: String,
    val cipherSuite: Int = MlsCrypto.CIPHER_SUITE_ID,
    val keyPackagesBase64: List<String>,
)

@Keep
@Serializable
data class KdsUploadKeyPackagesResponse(
    val sipUri: String = "",
    val storedCount: Int = 0,
    val availableCount: Int = storedCount,
)

@Keep
@Serializable
data class KdsFetchKeyPackageResponse(
    val sipUri: String = "",
    val cipherSuite: Int = MlsCrypto.CIPHER_SUITE_ID,
    val keyPackageBase64: String,
    val refHashHex: String? = null,
)

@Keep
@Serializable
data class KdsPostWelcomeRequest(
    val groupIdHex: String,
    val epoch: Long,
    val era: Long = 0L,
    val recipientSipUris: List<String>,
    val welcomeBase64: String,
    val commitBase64: String? = null,
    val groupInfoBase64: String? = null,
    val senderSipUri: String? = null,
)

@Keep
@Serializable
data class KdsPostWelcomeResponse(
    val accepted: Boolean = true,
    val groupIdHex: String = "",
    val epoch: Long = 0L,
    val conflictCurrentEpoch: Long? = null,
)

@Keep
@Serializable
data class KdsPendingWelcome(
    val id: String = "",
    val groupIdHex: String,
    val epoch: Long = 0L,
    val era: Long = 0L,
    val senderSipUri: String = "",
    val welcomeBase64: String,
    val groupInfoBase64: String? = null,
) {
    /** Decodes [welcomeBase64] into raw RFC 9420 `MLSMessage(mls_welcome)` wire bytes. */
    fun decodeWelcomeBytes(): ByteArray = Base64.getDecoder().decode(welcomeBase64)

    /** Decodes optional [groupInfoBase64] into raw RFC 9420 `MLSMessage(mls_group_info)` bytes. */
    fun decodeGroupInfoBytes(): ByteArray? = groupInfoBase64?.let { Base64.getDecoder().decode(it) }
}

@Keep
@Serializable
data class KdsFetchWelcomesResponse(
    val sipUri: String = "",
    val welcomes: List<KdsPendingWelcome> = emptyList(),
)

/**
 * GSMA `RCC.16` Key Distribution Service (KDS) HTTPS client built on OkHttp 5.3.2.
 *
 * Accepts a caller-configured [OkHttpClient] so Conscrypt TLS 1.3 + system/lab CA trust managers
 * and timeouts are configured uniformly by the runtime.
 */
class KdsClient(
    baseUrl: String,
    private val httpClient: OkHttpClient,
    private val bearerToken: String? = null,
    allowCleartextForTests: Boolean = false,
) {
    private val baseHttpUrl: HttpUrl = baseUrl.trimEnd('/').toHttpUrl().also { parsed ->
        if (!allowCleartextForTests && parsed.scheme != "https") {
            throw IllegalArgumentException("KdsClient requires an https:// baseUrl, got scheme=${parsed.scheme}")
        }
    }

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    /**
     * `POST /kds/v1/keypackages`
     * Uploads a batch of serialized RFC 9420 `KeyPackage` messages for [sipUri].
     */
    suspend fun uploadKeyPackages(
        sipUri: String,
        keyPackages: List<ByteArray>,
        cipherSuite: Int = MlsCrypto.CIPHER_SUITE_ID,
    ): KdsUploadKeyPackagesResponse {
        require(sipUri.isNotBlank()) { "sipUri must not be blank" }
        require(keyPackages.isNotEmpty()) { "keyPackages must not be empty" }

        val encoder = Base64.getEncoder()
        val payload = KdsUploadKeyPackagesRequest(
            sipUri = sipUri,
            cipherSuite = cipherSuite,
            keyPackagesBase64 = keyPackages.map { encoder.encodeToString(it) },
        )
        val url = baseHttpUrl.newBuilder()
            .addPathSegments("kds/v1/keypackages")
            .build()
        val body = json.encodeToString(KdsUploadKeyPackagesRequest.serializer(), payload)
            .toRequestBody(JSON_MEDIA_TYPE)

        val responseBody = executeRequest(
            requestBuilder(url).post(body).build()
        )
        return decodeJson(responseBody, KdsUploadKeyPackagesResponse.serializer())
    }

    /**
     * `GET /kds/v1/keypackages/{sipUri}`
     * Fetches and claims one unused RFC 9420 `KeyPackage` for peer [sipUri].
     */
    suspend fun fetchKeyPackage(sipUri: String): ByteArray {
        require(sipUri.isNotBlank()) { "sipUri must not be blank" }
        val url = baseHttpUrl.newBuilder()
            .addPathSegments("kds/v1/keypackages")
            .addPathSegment(sipUri)
            .build()
        val responseBody = executeRequest(
            requestBuilder(url).get().build()
        )
        val dto = decodeJson(responseBody, KdsFetchKeyPackageResponse.serializer())
        return try {
            Base64.getDecoder().decode(dto.keyPackageBase64)
        } catch (e: IllegalArgumentException) {
            throw KdsException(null, "Invalid Base64 keyPackage returned by KDS for $sipUri", e)
        }
    }

    /**
     * `POST /kds/v1/groups/{groupIdHex}/welcome`
     * Publishes a Welcome (and optional Commit / GroupInfo) for newly added members of [groupId].
     * Throws [KdsEpochConflictException] on HTTP `409 Conflict`.
     */
    suspend fun postWelcome(
        groupId: ByteArray,
        epoch: Long,
        recipientSipUris: List<String>,
        welcomeBytes: ByteArray,
        commitBytes: ByteArray? = null,
        groupInfoBytes: ByteArray? = null,
        era: Long = 0L,
        senderSipUri: String? = null,
    ): KdsPostWelcomeResponse {
        require(groupId.isNotEmpty()) { "groupId must not be empty" }
        require(recipientSipUris.isNotEmpty()) { "recipientSipUris must not be empty" }
        require(welcomeBytes.isNotEmpty()) { "welcomeBytes must not be empty" }

        val groupIdHex = groupId.toHex()
        val encoder = Base64.getEncoder()
        val payload = KdsPostWelcomeRequest(
            groupIdHex = groupIdHex,
            epoch = epoch,
            era = era,
            recipientSipUris = recipientSipUris,
            welcomeBase64 = encoder.encodeToString(welcomeBytes),
            commitBase64 = commitBytes?.let { encoder.encodeToString(it) },
            groupInfoBase64 = groupInfoBytes?.let { encoder.encodeToString(it) },
            senderSipUri = senderSipUri,
        )
        val url = baseHttpUrl.newBuilder()
            .addPathSegments("kds/v1/groups")
            .addPathSegment(groupIdHex)
            .addPathSegment("welcome")
            .build()
        val body = json.encodeToString(KdsPostWelcomeRequest.serializer(), payload)
            .toRequestBody(JSON_MEDIA_TYPE)

        val responseBody = executeRequest(
            requestBuilder(url).post(body).build()
        )
        return decodeJson(responseBody, KdsPostWelcomeResponse.serializer())
    }

    /**
     * `GET /kds/v1/groups/welcomes/{sipUri}`
     * Drains pending MLS `Welcome` envelopes queued for [sipUri].
     */
    suspend fun fetchWelcomes(sipUri: String): List<KdsPendingWelcome> {
        require(sipUri.isNotBlank()) { "sipUri must not be blank" }
        val url = baseHttpUrl.newBuilder()
            .addPathSegments("kds/v1/groups/welcomes")
            .addPathSegment(sipUri)
            .build()
        val responseBody = executeRequest(
            requestBuilder(url).get().build()
        )
        val dto = decodeJson(responseBody, KdsFetchWelcomesResponse.serializer())
        return dto.welcomes
    }

    private fun requestBuilder(url: HttpUrl): Request.Builder {
        val builder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
        if (!bearerToken.isNullOrBlank()) {
            builder.header("Authorization", "Bearer $bearerToken")
        }
        return builder
    }

    private suspend fun executeRequest(request: Request): String =
        suspendCancellableCoroutine { cont ->
            val call = httpClient.newCall(request)
            cont.invokeOnCancellation {
                call.cancel()
            }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    if (cont.isActive) {
                        cont.resumeWithException(
                            KdsException(null, "KDS network failure for ${request.url.encodedPath}: ${e.message}", e)
                        )
                    }
                }

                override fun onResponse(call: Call, response: Response) {
                    response.use { resp ->
                        val bodyText = try {
                            readBoundedUtf8(resp)
                        } catch (e: IOException) {
                            if (cont.isActive) cont.resumeWithException(e)
                            return
                        }
                        if (resp.code == 409) {
                            val conflictEpoch = runCatching {
                                json.decodeFromString(KdsPostWelcomeResponse.serializer(), bodyText)
                                    .conflictCurrentEpoch
                            }.getOrNull()
                            if (cont.isActive) {
                                cont.resumeWithException(
                                    KdsEpochConflictException(
                                        currentEpoch = conflictEpoch,
                                        message = "KDS epoch conflict (409) on ${request.url.encodedPath}",
                                    )
                                )
                            }
                            return
                        }
                        if (!resp.isSuccessful) {
                            if (cont.isActive) {
                                cont.resumeWithException(
                                    KdsException(
                                        httpCode = resp.code,
                                        message = "KDS HTTP ${resp.code} on ${request.url.encodedPath}: ${bodyText.take(256)}",
                                    )
                                )
                            }
                            return
                        }
                        if (cont.isActive) {
                            cont.resume(bodyText)
                        }
                    }
                }
            })
        }

    private fun readBoundedUtf8(response: Response): String {
        val body = response.body
        val declaredLen = body.contentLength()
        if (declaredLen > MAX_RESPONSE_BYTES.toLong()) {
            throw KdsException(response.code, "KDS response exceeds max allowed size ($declaredLen bytes)")
        }
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        body.byteStream().use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > MAX_RESPONSE_BYTES) {
                    throw KdsException(response.code, "KDS response body exceeded $MAX_RESPONSE_BYTES byte cap")
                }
                out.write(buf, 0, n)
            }
        }
        return out.toByteArray().decodeToString()
    }

    private fun <T> decodeJson(
        body: String,
        serializer: kotlinx.serialization.DeserializationStrategy<T>,
    ): T = try {
        json.decodeFromString(serializer, body)
    } catch (e: RuntimeException) {
        throw KdsException(null, "Malformed KDS JSON response: ${e.message}", e)
    }

    companion object {
        private const val MAX_RESPONSE_BYTES: Int = 4 * 1024 * 1024
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
    }
}
