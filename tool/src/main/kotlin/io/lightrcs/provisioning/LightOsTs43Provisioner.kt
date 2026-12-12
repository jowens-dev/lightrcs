package io.lightrcs.provisioning

import androidx.annotation.Keep
import com.thelightphone.sdk.callRemoteServiceMethod
import com.thelightphone.sdk.shared.LightResult
import com.thelightphone.sdk.shared.LightServiceMethod
import io.lightrcs.transport.TlsConfig
import io.lightrcs.transport.TlsSocketFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.io.InputStream
import java.util.Base64
import kotlin.time.Duration.Companion.seconds

/**
 * Deliverable B Binder IPC method contracts (`RcsGetSubscriptionInfo`, `RcsIccAuthenticate`,
 * `RcsPublishAutoConfig`) matching architecture spec §3.2 verbatim.
 *
 * Extending [LightServiceMethod.CustomServiceMethod] compiles cleanly against unmodified
 * `light-sdk v0.4.2` while speaking the exact Binder wire IDs once Deliverable B PR-2 lands
 * on `com.lightos`.
 */
@Keep
object RcsProvisioningIpcMethods {
    object RcsGetSubscriptionInfo :
        LightServiceMethod.CustomServiceMethod<Unit, RcsGetSubscriptionInfo.Response>() {
        override val id: String = "RcsGetSubscriptionInfo"
        override val requestSerializer: KSerializer<Unit> = Unit.serializer()
        override val responseSerializer: KSerializer<Response> = Response.serializer()

        @Keep
        @Serializable
        data class Response(
            val subscriptionId: Int,
            val msisdnE164: String? = null,
            val mccMnc: String,
            val carrierId: Int,
            val imsSingleRegSupported: Boolean,
            val acsEntitlementUrl: String? = null,
            val activeImsRegistered: Boolean,
        )
    }

    object RcsIccAuthenticate :
        LightServiceMethod.CustomServiceMethod<RcsIccAuthenticate.Request, RcsIccAuthenticate.Response>() {
        override val id: String = "RcsIccAuthenticate"
        override val requestSerializer: KSerializer<Request> = Request.serializer()
        override val responseSerializer: KSerializer<Response> = Response.serializer()

        const val APP_TYPE_USIM: Int = 2
        const val APP_TYPE_ISIM: Int = 5
        const val AUTH_TYPE_EAP_SIM: Int = 128
        const val AUTH_TYPE_EAP_AKA: Int = 129
        const val MAX_CHALLENGE_BASE64_BYTES: Int = 512

        @Keep
        @Serializable
        data class Request(
            val subscriptionId: Int,
            val appType: Int,
            val authType: Int,
            val challengeBase64: String,
        )

        @Keep
        @Serializable
        data class Response(
            val responseBase64: String? = null,
            val status: String,
        )
    }

    object RcsPublishAutoConfig :
        LightServiceMethod.CustomServiceMethod<RcsPublishAutoConfig.Request, RcsPublishAutoConfig.Response>() {
        override val id: String = "RcsPublishAutoConfig"
        override val requestSerializer: KSerializer<Request> = Request.serializer()
        override val responseSerializer: KSerializer<Response> = Response.serializer()

        @Keep
        @Serializable
        data class Request(
            val subscriptionId: Int,
            val rcsVersion: String,
            val rcsProfile: String,
            val clientVendor: String,
            val clientVersion: String,
            val autoConfigXmlBase64: String? = null,
            val isCompressed: Boolean = false,
        )

        @Keep
        @Serializable
        data class Response(val accepted: Boolean)
    }
}

/** Injectable IPC seam for [LightOsTs43Provisioner] so JVM tests can mock Deliverable B responses. */
interface LightOsProvisioningIpc {
    suspend fun getSubscriptionInfo(): LightResult<RcsProvisioningIpcMethods.RcsGetSubscriptionInfo.Response>
    suspend fun iccAuthenticate(
        request: RcsProvisioningIpcMethods.RcsIccAuthenticate.Request,
    ): LightResult<RcsProvisioningIpcMethods.RcsIccAuthenticate.Response>
    suspend fun publishAutoConfig(
        request: RcsProvisioningIpcMethods.RcsPublishAutoConfig.Request,
    ): LightResult<RcsProvisioningIpcMethods.RcsPublishAutoConfig.Response>
}

object DefaultLightOsProvisioningIpc : LightOsProvisioningIpc {
    private val ipcTimeout = 3.seconds

    override suspend fun getSubscriptionInfo(): LightResult<RcsProvisioningIpcMethods.RcsGetSubscriptionInfo.Response> =
        runCatching {
            callRemoteServiceMethod(
                RcsProvisioningIpcMethods.RcsGetSubscriptionInfo,
                Unit,
                timeout = ipcTimeout,
            )
        }.getOrElse {
            LightResult.Error(LightResult.ErrorCode.Unknown, it.message ?: "LightOS IPC unavailable")
        }

    override suspend fun iccAuthenticate(
        request: RcsProvisioningIpcMethods.RcsIccAuthenticate.Request,
    ): LightResult<RcsProvisioningIpcMethods.RcsIccAuthenticate.Response> =
        runCatching {
            callRemoteServiceMethod(
                RcsProvisioningIpcMethods.RcsIccAuthenticate,
                request,
                timeout = ipcTimeout,
            )
        }.getOrElse {
            LightResult.Error(LightResult.ErrorCode.Unknown, it.message ?: "LightOS IPC unavailable")
        }

    override suspend fun publishAutoConfig(
        request: RcsProvisioningIpcMethods.RcsPublishAutoConfig.Request,
    ): LightResult<RcsProvisioningIpcMethods.RcsPublishAutoConfig.Response> =
        runCatching {
            callRemoteServiceMethod(
                RcsProvisioningIpcMethods.RcsPublishAutoConfig,
                request,
                timeout = ipcTimeout,
            )
        }.getOrElse {
            LightResult.Error(LightResult.ErrorCode.Unknown, it.message ?: "LightOS IPC unavailable")
        }
}

/**
 * GSMA `TS.43` Carrier Entitlement provisioner for [ProvisioningMode.LIGHTOS_CARRIER_IMS].
 *
 * Targets Deliverable B's `com.lightos` (`uid=1000`) IPC broker (`RcsGetSubscriptionInfo`,
 * `RcsIccAuthenticate`, `RcsPublishAutoConfig`) and strictly trusts ONLY Android's system CA store.
 * On unmodified `light-sdk v0.4.2`, [isSupportedOnDevice] gracefully returns `false` and
 * [fetchConfig] returns [ProvisioningResult.TransientFailure] without crashing.
 */
class LightOsTs43Provisioner(
    private val ipc: LightOsProvisioningIpc = DefaultLightOsProvisioningIpc,
    private val parser: WapProvisioningParser = WapProvisioningParser(),
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val httpClientOverride: OkHttpClient? = null,
) : RcsProvisioningProvider {

    override val mode: ProvisioningMode = ProvisioningMode.LIGHTOS_CARRIER_IMS

    private val client: OkHttpClient by lazy {
        // Production carrier mode NEVER trusts lab CAs.
        httpClientOverride ?: TlsSocketFactory.buildOkHttpClient(
            TlsConfig(mode = ProvisioningMode.LIGHTOS_CARRIER_IMS, labCaPem = null),
        )
    }

    override suspend fun isSupportedOnDevice(): Boolean {
        return when (val result = ipc.getSubscriptionInfo()) {
            is LightResult.Success ->
                result.data.imsSingleRegSupported && !result.data.acsEntitlementUrl.isNullOrBlank()
            is LightResult.Error -> false
        }
    }

    override suspend fun fetchConfig(currentVersion: Int, otpCode: String?): ProvisioningResult {
        val subInfo = when (val result = ipc.getSubscriptionInfo()) {
            is LightResult.Success -> result.data
            is LightResult.Error -> {
                return ProvisioningResult.TransientFailure(
                    httpCode = null,
                    message = "LightOS carrier IMS provisioning unsupported on this OS build (${result.code}: ${result.extra ?: "requires Deliverable B"})",
                )
            }
        }

        val entitlementUrl = subInfo.acsEntitlementUrl?.takeIf { it.startsWith("https://", ignoreCase = true) }
            ?: return ProvisioningResult.TransientFailure(
                httpCode = null,
                message = "Carrier ACS/TS.43 entitlement URL is not configured for carrierId=${subInfo.carrierId}",
            )

        // Publish client capabilities into AOSP ProvisioningManager prior to entitlement exchange.
        ipc.publishAutoConfig(
            RcsProvisioningIpcMethods.RcsPublishAutoConfig.Request(
                subscriptionId = subInfo.subscriptionId,
                rcsVersion = OpenAcsProvisioner.RCS_VERSION,
                rcsProfile = OpenAcsProvisioner.RCS_PROFILE,
                clientVendor = OpenAcsProvisioner.CLIENT_VENDOR,
                clientVersion = OpenAcsProvisioner.CLIENT_VERSION,
                autoConfigXmlBase64 = null,
                isCompressed = false,
            ),
        )

        val baseUrl = entitlementUrl.toHttpUrlOrNull()
            ?: return ProvisioningResult.TransientFailure(null, "Malformed carrier entitlement URL")

        return withContext(Dispatchers.IO) {
            try {
                val initialUrl = baseUrl.newBuilder()
                    .setQueryParameter("vers", currentVersion.toString())
                    .setQueryParameter("entitlement_version", "2.0")
                    .setQueryParameter("rcs_version", OpenAcsProvisioner.RCS_VERSION)
                    .setQueryParameter("rcs_profile", OpenAcsProvisioner.RCS_PROFILE)
                    .setQueryParameter("app", "ap2002")
                    .apply { if (!otpCode.isNullOrBlank()) setQueryParameter("OTP", otpCode.trim()) }
                    .build()

                val firstRequest = Request.Builder()
                    .url(initialUrl)
                    .get()
                    .header("Accept", "application/vnd.gsma.eap-relay.v1.0+json, application/vnd.wap.connectivity-xml, application/xml")
                    .build()

                client.newCall(firstRequest).execute().use { response ->
                    val eapChallenge = response.header("X-GSMA-EAP-AKA-Challenge")?.trim()
                    if (response.code == 401 && !eapChallenge.isNullOrEmpty()) {
                        if (eapChallenge.length > RcsProvisioningIpcMethods.RcsIccAuthenticate.MAX_CHALLENGE_BASE64_BYTES) {
                            return@withContext ProvisioningResult.TransientFailure(401, "EAP-AKA challenge exceeds 512B limit")
                        }
                        val akaResult = ipc.iccAuthenticate(
                            RcsProvisioningIpcMethods.RcsIccAuthenticate.Request(
                                subscriptionId = subInfo.subscriptionId,
                                appType = RcsProvisioningIpcMethods.RcsIccAuthenticate.APP_TYPE_USIM,
                                authType = RcsProvisioningIpcMethods.RcsIccAuthenticate.AUTH_TYPE_EAP_AKA,
                                challengeBase64 = eapChallenge,
                            ),
                        )
                        val akaResponse = when (akaResult) {
                            is LightResult.Success -> akaResult.data
                            is LightResult.Error -> {
                                return@withContext ProvisioningResult.TransientFailure(
                                    httpCode = 401,
                                    message = "UICC EAP-AKA authentication failed: ${akaResult.code}",
                                )
                            }
                        }
                        if (akaResponse.status != "OK" || akaResponse.responseBase64.isNullOrBlank()) {
                            return@withContext ProvisioningResult.TransientFailure(
                                httpCode = 401,
                                message = "UICC EAP-AKA returned status=${akaResponse.status}",
                            )
                        }
                        val cookie = response.header("Set-Cookie")?.substringBefore(';')?.trim()
                        val secondReq = Request.Builder()
                            .url(initialUrl)
                            .get()
                            .header("X-GSMA-EAP-AKA-Response", akaResponse.responseBase64)
                            .apply { if (!cookie.isNullOrEmpty()) header("Cookie", cookie) }
                            .build()
                        return@withContext executeXmlResponse(secondReq, subInfo)
                    }

                    val bodyText = readBoundedText(response.body.byteStream(), WapProvisioningParser.MAX_XML_BYTES)
                        ?: return@withContext ProvisioningResult.TransientFailure(response.code, "Carrier TS.43 response exceeded 512 KiB cap")
                    handleHttpResponse(response.code, response.message, response.header("Set-Cookie"), response.header("Retry-After"), bodyText, subInfo)
                }
            } catch (e: IOException) {
                ProvisioningResult.TransientFailure(null, "TS.43 network error: ${e.message}")
            } catch (t: Throwable) {
                ProvisioningResult.TransientFailure(null, "TS.43 entitlement error: ${t.message}")
            }
        }
    }

    private suspend fun executeXmlResponse(
        request: Request,
        subInfo: RcsProvisioningIpcMethods.RcsGetSubscriptionInfo.Response,
    ): ProvisioningResult {
        client.newCall(request).execute().use { response ->
            val bodyText = readBoundedText(response.body.byteStream(), WapProvisioningParser.MAX_XML_BYTES)
                ?: return ProvisioningResult.TransientFailure(response.code, "Carrier TS.43 response exceeded 512 KiB cap")
            return handleHttpResponse(
                code = response.code,
                reasonPhrase = response.message,
                setCookie = response.header("Set-Cookie"),
                retryAfter = response.header("Retry-After"),
                bodyText = bodyText,
                subInfo = subInfo,
            )
        }
    }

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

    private suspend fun handleHttpResponse(
        code: Int,
        reasonPhrase: String,
        setCookie: String?,
        retryAfter: String?,
        bodyText: String,
        subInfo: RcsProvisioningIpcMethods.RcsGetSubscriptionInfo.Response,
    ): ProvisioningResult {
        return when (code) {
            200 -> {
                val parsed = parser.parse(
                    xml = bodyText,
                    nowEpochMs = clockMs(),
                    fallbackMsisdnE164 = subInfo.msisdnE164,
                )
                if (parsed is ProvisioningResult.Provisioned) {
                    val xmlB64 = Base64.getEncoder().encodeToString(bodyText.toByteArray(Charsets.UTF_8))
                    ipc.publishAutoConfig(
                        RcsProvisioningIpcMethods.RcsPublishAutoConfig.Request(
                            subscriptionId = subInfo.subscriptionId,
                            rcsVersion = OpenAcsProvisioner.RCS_VERSION,
                            rcsProfile = OpenAcsProvisioner.RCS_PROFILE,
                            clientVendor = OpenAcsProvisioner.CLIENT_VENDOR,
                            clientVersion = OpenAcsProvisioner.CLIENT_VERSION,
                            autoConfigXmlBase64 = xmlB64,
                            isCompressed = false,
                        ),
                    )
                }
                parsed
            }

            202, 401 -> ProvisioningResult.OtpRequired(
                sessionCookie = setCookie?.substringBefore(';')?.trim().orEmpty(),
                retryAfterSec = retryAfter?.toIntOrNull()?.coerceIn(1, 300) ?: 30,
            )

            403, 410, 511 -> ProvisioningResult.DisabledByCarrier("Carrier TS.43 rejected entitlement (HTTP $code)")
            else -> ProvisioningResult.TransientFailure(code, "Carrier TS.43 HTTP $code $reasonPhrase".trim())
        }
    }
}
