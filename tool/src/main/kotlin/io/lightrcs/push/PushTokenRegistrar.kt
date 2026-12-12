package io.lightrcs.push

import androidx.annotation.Keep
import io.lightrcs.data.KeyMaterialStore
import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.provisioning.RcsProvisioningConfig
import io.lightrcs.transport.TlsConfig
import io.lightrcs.transport.TlsSocketFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Credentials
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.security.SecureRandom
import java.util.Base64

@Keep
@Serializable
data class PushRegistrationPayload(
    val impuSipUri: String,
    val msisdnE164: String,
    val pushEndpoint: String,
    val hmacSecretBase64Url: String,
    val tickleVersion: Int = PushTickleCodec.PROTOCOL_VERSION,
    val pubKey: String? = null,
    val authSecret: String? = null,
)

/**
 * Storage-safe result of registering UnifiedPush credentials.
 * [hmacSecretWrapped] is AES-256-GCM wrapped via [KeyMaterialStore] (never plaintext).
 */
data class PushRegistrationResult(
    val pushEndpoint: String,
    val hmacSecretKeyId: String,
    val hmacSecretWrapped: ByteArray,
    val registeredAtEpochMs: Long,
) {
    override fun equals(other: Any?): Boolean =
        other is PushRegistrationResult &&
            pushEndpoint == other.pushEndpoint &&
            hmacSecretKeyId == other.hmacSecretKeyId &&
            hmacSecretWrapped.contentEquals(other.hmacSecretWrapped) &&
            registeredAtEpochMs == other.registeredAtEpochMs

    override fun hashCode(): Int {
        var result = pushEndpoint.hashCode()
        result = 31 * result + hmacSecretKeyId.hashCode()
        result = 31 * result + hmacSecretWrapped.contentHashCode()
        result = 31 * result + registeredAtEpochMs.hashCode()
        return result
    }
}

/**
 * Registers the UnifiedPush endpoint URL + per-device 256-bit HMAC tickle secret with
 * [RcsProvisioningConfig.pushRegistrationUrl] over TLS 1.3 (`OkHttp 5.3.2`).
 *
 * Security invariant: plaintext HMAC secrets live only briefly in RAM during registration
 * and are immediately wrapped via [KeyMaterialStore] and zeroized in `finally`.
 */
class PushTokenRegistrar(
    private val keyMaterialStore: KeyMaterialStore,
    private val mode: ProvisioningMode = ProvisioningMode.DOCKER_LAB,
    private val labCaPem: String? = null,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val httpClientOverride: OkHttpClient? = null,
) {
    companion object {
        const val HMAC_SECRET_BYTES: Int = 32
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
        }
    }

    private val client: OkHttpClient by lazy {
        httpClientOverride ?: TlsSocketFactory.buildOkHttpClient(
            TlsConfig(mode = mode, labCaPem = labCaPem),
        )
    }

    private val b64UrlEncoder = Base64.getUrlEncoder().withoutPadding()

    suspend fun register(
        config: RcsProvisioningConfig,
        pushEndpoint: String,
        existingWrappedSecret: ByteArray? = null,
        rfc8291PubKey: String? = null,
        rfc8291AuthSecret: String? = null,
    ): Result<PushRegistrationResult> = withContext(Dispatchers.IO) {
        runCatching {
            val registrationUrl = config.pushRegistrationUrl
                ?.takeIf { it.startsWith("https://", ignoreCase = true) }
                ?: throw IllegalStateException("pushRegistrationUrl must be configured with HTTPS")

            require(pushEndpoint.isNotBlank()) { "UnifiedPush endpoint must not be blank" }
            val keyId = config.impuSipUri

            val rawSecret = if (existingWrappedSecret != null) {
                keyMaterialStore.unwrapPushTickleSecret(keyId, existingWrappedSecret)
            } else {
                ByteArray(HMAC_SECRET_BYTES).also { secureRandom.nextBytes(it) }
            }

            try {
                val payload = PushRegistrationPayload(
                    impuSipUri = config.impuSipUri,
                    msisdnE164 = config.msisdnE164,
                    pushEndpoint = pushEndpoint.trim(),
                    hmacSecretBase64Url = b64UrlEncoder.encodeToString(rawSecret),
                    tickleVersion = PushTickleCodec.PROTOCOL_VERSION,
                    pubKey = rfc8291PubKey,
                    authSecret = rfc8291AuthSecret,
                )
                val bodyJson = json.encodeToString(PushRegistrationPayload.serializer(), payload)
                val reqBuilder = Request.Builder()
                    .url(registrationUrl)
                    .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
                    .header("Accept", "application/json")

                if (!config.sipAuthPassword.isNullOrEmpty()) {
                    reqBuilder.header(
                        "Authorization",
                        Credentials.basic(config.impiAuthUser, config.sipAuthPassword),
                    )
                }

                client.newCall(reqBuilder.build()).execute().use { response ->
                    if (!response.isSuccessful) {
                        throw IOException("Push token registration failed with HTTP ${response.code}")
                    }
                }

                val wrappedSecret = existingWrappedSecret
                    ?: keyMaterialStore.wrapPushTickleSecret(keyId, rawSecret)

                PushRegistrationResult(
                    pushEndpoint = pushEndpoint.trim(),
                    hmacSecretKeyId = keyId,
                    hmacSecretWrapped = wrappedSecret,
                    registeredAtEpochMs = clockMs(),
                )
            } finally {
                rawSecret.fill(0)
            }
        }
    }
}
