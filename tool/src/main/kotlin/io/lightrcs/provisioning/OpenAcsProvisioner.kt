package io.lightrcs.provisioning

import io.lightrcs.transport.TlsConfig
import io.lightrcs.transport.TlsSocketFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.io.InputStream

/**
 * Optional local Docker lab overrides applied after parsing `wap-provisioningdoc` XML.
 */
data class LabProvisioningOverrides(
    val sipProxyHost: String? = null,
    val sipProxyPort: Int? = null,
    val msrpRelayHost: String? = null,
    val msrpRelayPort: Int? = null,
    val kdsBaseUri: String? = null,
    val mailboxDrainUrl: String? = null,
    val pushRegistrationUrl: String? = null,
)

/**
 * GSMA `RCC.14` HTTPS Auto-Configuration Server (ACS) client for [ProvisioningMode.DOCKER_LAB].
 *
 * Uses OkHttp 5.3.2 configured via [TlsSocketFactory] (TLS 1.3 + custom lab CA PEM strictly in
 * `DOCKER_LAB` mode). Supports HTTP 200 XML -> [ProvisioningResult.Provisioned],
 * HTTP 202/401 OTP -> [ProvisioningResult.OtpRequired], `version <= 0` / HTTP 403/410 ->
 * [ProvisioningResult.DisabledByCarrier], and bounded transient failure handling.
 */
class OpenAcsProvisioner(
    private val acsBaseUrl: String,
    private val msisdnE164: String,
    private val labCaPem: String? = null,
    private val acsAuthToken: String? = null,
    private val overrides: LabProvisioningOverrides = LabProvisioningOverrides(),
    private val parser: WapProvisioningParser = WapProvisioningParser(),
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val httpClientOverride: OkHttpClient? = null,
) : RcsProvisioningProvider {

    override val mode: ProvisioningMode = ProvisioningMode.DOCKER_LAB

    @Volatile
    private var lastOtpSessionCookie: String? = null

    private val client: OkHttpClient by lazy {
        httpClientOverride ?: TlsSocketFactory.buildOkHttpClient(
            TlsConfig(
                mode = ProvisioningMode.DOCKER_LAB,
                labCaPem = labCaPem,
            ),
        )
    }

    override suspend fun isSupportedOnDevice(): Boolean =
        acsBaseUrl.startsWith("https://", ignoreCase = true) && msisdnE164.isNotBlank()

    override suspend fun fetchConfig(currentVersion: Int, otpCode: String?): ProvisioningResult {
        if (!acsBaseUrl.startsWith("https://", ignoreCase = true)) {
            return ProvisioningResult.TransientFailure(null, "ACS URL must use HTTPS")
        }
        val parsedUrl = acsBaseUrl.toHttpUrlOrNull()
            ?: return ProvisioningResult.TransientFailure(null, "Invalid ACS URL: '$acsBaseUrl'")

        val urlBuilder = parsedUrl.newBuilder()
            .setQueryParameter("vers", currentVersion.toString())
            .setQueryParameter("rcs_version", RCS_VERSION)
            .setQueryParameter("rcs_profile", RCS_PROFILE)
            .setQueryParameter("client_vendor", CLIENT_VENDOR)
            .setQueryParameter("client_version", CLIENT_VERSION)
            .setQueryParameter("msisdn", msisdnE164)

        if (!otpCode.isNullOrBlank()) {
            urlBuilder.setQueryParameter("OTP", otpCode.trim())
        }

        val requestBuilder = Request.Builder()
            .url(urlBuilder.build())
            .get()
            .header("Accept", "application/vnd.wap.connectivity-xml, application/xml, text/xml")
            .header("User-Agent", "$CLIENT_VENDOR/$CLIENT_VERSION ($RCS_PROFILE)")

        if (!acsAuthToken.isNullOrBlank()) {
            requestBuilder.header("Authorization", "Bearer $acsAuthToken")
        }
        lastOtpSessionCookie?.let { cookie ->
            requestBuilder.header("Cookie", cookie)
        }

        return withContext(Dispatchers.IO) {
            try {
                client.newCall(requestBuilder.build()).execute().use { response ->
                    val code = response.code
                    val setCookie = response.header("Set-Cookie")
                        ?.substringBefore(';')
                        ?.trim()
                        ?.takeIf { it.isNotEmpty() }

                    when (code) {
                        200 -> {
                            val rawBody = readBoundedText(response.body.byteStream(), WapProvisioningParser.MAX_XML_BYTES)
                                ?: return@use ProvisioningResult.TransientFailure(
                                    httpCode = 200,
                                    message = "ACS XML response exceeded ${WapProvisioningParser.MAX_XML_BYTES}-byte cap",
                                )
                            lastOtpSessionCookie = null
                            val parsed = parser.parse(
                                xml = rawBody,
                                nowEpochMs = clockMs(),
                                fallbackMsisdnE164 = msisdnE164,
                            )
                            if (parsed is ProvisioningResult.Provisioned) {
                                ProvisioningResult.Provisioned(applyOverrides(parsed.config))
                            } else {
                                parsed
                            }
                        }

                        202, 401 -> {
                            val cookie = setCookie ?: lastOtpSessionCookie ?: ""
                            if (cookie.isNotEmpty()) {
                                lastOtpSessionCookie = cookie
                            }
                            val retryAfter = response.header("Retry-After")?.toIntOrNull()
                                ?.coerceIn(1, 300)
                                ?: DEFAULT_OTP_RETRY_AFTER_SEC
                            ProvisioningResult.OtpRequired(
                                sessionCookie = cookie,
                                retryAfterSec = retryAfter,
                            )
                        }

                        403, 410, 511 -> {
                            ProvisioningResult.DisabledByCarrier(
                                reason = "ACS rejected client provisioning (HTTP $code)",
                            )
                        }

                        else -> {
                            ProvisioningResult.TransientFailure(
                                httpCode = code,
                                message = "ACS returned HTTP $code ${response.message}".trim(),
                            )
                        }
                    }
                }
            } catch (e: IOException) {
                ProvisioningResult.TransientFailure(
                    httpCode = null,
                    message = "ACS network error: ${e.message ?: "I/O failure"}",
                )
            } catch (t: Throwable) {
                ProvisioningResult.TransientFailure(
                    httpCode = null,
                    message = "ACS provisioning failure: ${t.message ?: "unexpected error"}",
                )
            }
        }
    }

    private fun applyOverrides(config: RcsProvisioningConfig): RcsProvisioningConfig =
        config.copy(
            sipProxyHost = overrides.sipProxyHost ?: config.sipProxyHost,
            sipProxyPort = overrides.sipProxyPort ?: config.sipProxyPort,
            msrpRelayHost = overrides.msrpRelayHost ?: config.msrpRelayHost,
            msrpRelayPort = overrides.msrpRelayPort ?: config.msrpRelayPort,
            kdsBaseUri = overrides.kdsBaseUri ?: config.kdsBaseUri,
            mailboxDrainUrl = overrides.mailboxDrainUrl ?: config.mailboxDrainUrl,
            pushRegistrationUrl = overrides.pushRegistrationUrl ?: config.pushRegistrationUrl,
        )

    private fun readBoundedText(stream: InputStream, maxBytes: Int): String? {
        val buf = ByteArray(maxBytes + 1)
        var total = 0
        while (total < buf.size) {
            val read = stream.read(buf, total, buf.size - total)
            if (read <= 0) break
            total += read
        }
        if (total > maxBytes) return null
        return String(buf, 0, total, Charsets.UTF_8)
    }

    companion object {
        const val RCS_VERSION: String = "8.0"
        const val RCS_PROFILE: String = "UP_3.0"
        const val CLIENT_VENDOR: String = "LIGHT"
        const val CLIENT_VERSION: String = "LightRCS-0.1.0"
        const val DEFAULT_OTP_RETRY_AFTER_SEC: Int = 30
    }
}
