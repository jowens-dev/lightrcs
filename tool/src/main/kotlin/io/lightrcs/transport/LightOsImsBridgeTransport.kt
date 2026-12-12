package io.lightrcs.transport

import androidx.annotation.Keep
import com.thelightphone.sdk.callRemoteServiceMethod
import com.thelightphone.sdk.shared.LightResult
import com.thelightphone.sdk.shared.LightServiceMethod
import io.lightrcs.provisioning.DefaultLightOsProvisioningIpc
import io.lightrcs.provisioning.LightOsProvisioningIpc
import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.provisioning.RcsProvisioningConfig
import io.lightrcs.provisioning.RcsProvisioningIpcMethods
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

/**
 * Deliverable B Binder IPC method contracts (`RcsManageSipDelegate`, `RcsSendSipMessage`,
 * `RcsNotifySipMessageReceived`, `RcsNotifySipMessageReceiveError`, `RcsCleanupSipSession`,
 * `RcsManageMsrpTunnel`) matching architecture spec §3.2 verbatim.
 */
@Keep
object RcsTransportIpcMethods {
    const val MAX_HEADER_SECTION_BYTES: Int = 14 * 1024
    const val MAX_RAW_CONTENT_BYTES: Int = 36 * 1024
    const val MAX_CONTENT_BASE64_BYTES: Int = 48 * 1024
    const val MAX_TOTAL_BINDER_JSON_BYTES: Int = 64 * 1024

    object RcsManageSipDelegate :
        LightServiceMethod.CustomServiceMethod<RcsManageSipDelegate.Request, RcsManageSipDelegate.Response>() {
        override val id: String = "RcsManageSipDelegate"
        override val requestSerializer: KSerializer<Request> = Request.serializer()
        override val responseSerializer: KSerializer<Response> = Response.serializer()

        @Keep
        @Serializable
        data class Request(
            val subscriptionId: Int,
            val action: String,
            val featureTags: List<String>,
            val maxUdpPayloadSizeBytes: Int = 1_300,
        )

        @Keep
        @Serializable
        data class Response(
            val delegateId: String,
            val queued: Boolean,
        )
    }

    object RcsSendSipMessage :
        LightServiceMethod.CustomServiceMethod<RcsSendSipMessage.Request, RcsSendSipMessage.Response>() {
        override val id: String = "RcsSendSipMessage"
        override val requestSerializer: KSerializer<Request> = Request.serializer()
        override val responseSerializer: KSerializer<Response> = Response.serializer()

        @Keep
        @Serializable
        data class Request(
            val delegateId: String,
            val configVersion: Long,
            val transactionId: String,
            val startLine: String,
            val headerSection: String,
            val contentBase64: String,
        )

        @Keep
        @Serializable
        data class Response(val queued: Boolean)
    }

    object RcsNotifySipMessageReceived :
        LightServiceMethod.CustomServiceMethod<RcsNotifySipMessageReceived.Request, Unit>() {
        override val id: String = "RcsNotifySipMessageReceived"
        override val requestSerializer: KSerializer<Request> = Request.serializer()
        override val responseSerializer: KSerializer<Unit> = Unit.serializer()

        @Keep
        @Serializable
        data class Request(
            val delegateId: String,
            val viaTransactionId: String,
        )
    }

    object RcsNotifySipMessageReceiveError :
        LightServiceMethod.CustomServiceMethod<RcsNotifySipMessageReceiveError.Request, Unit>() {
        override val id: String = "RcsNotifySipMessageReceiveError"
        override val requestSerializer: KSerializer<Request> = Request.serializer()
        override val responseSerializer: KSerializer<Unit> = Unit.serializer()

        @Keep
        @Serializable
        data class Request(
            val delegateId: String,
            val viaTransactionId: String,
            val reason: Int,
        )
    }

    object RcsCleanupSipSession :
        LightServiceMethod.CustomServiceMethod<RcsCleanupSipSession.Request, Unit>() {
        override val id: String = "RcsCleanupSipSession"
        override val requestSerializer: KSerializer<Request> = Request.serializer()
        override val responseSerializer: KSerializer<Unit> = Unit.serializer()

        @Keep
        @Serializable
        data class Request(
            val delegateId: String,
            val callId: String,
        )
    }

    object RcsManageMsrpTunnel :
        LightServiceMethod.CustomServiceMethod<RcsManageMsrpTunnel.Request, RcsManageMsrpTunnel.Response>() {
        override val id: String = "RcsManageMsrpTunnel"
        override val requestSerializer: KSerializer<Request> = Request.serializer()
        override val responseSerializer: KSerializer<Response> = Response.serializer()

        @Keep
        @Serializable
        data class Request(
            val delegateId: String,
            val action: String,
            val tunnelId: String? = null,
            val remoteHost: String? = null,
            val remotePort: Int? = null,
        )

        @Keep
        @Serializable
        data class Response(
            val tunnelId: String,
            val loopbackPort: Int? = null,
            val sessionBearerHex: String? = null,
        )
    }
}

/**
 * Typed JSON envelope pushed by `com.lightos` over `PUSH_INSTANCE_LOCAL` (Spec §3.2).
 */
@Keep
@Serializable
data class LocalImsEventEnvelope(
    val type: String,
    val delegateId: String = "",
    val configVersion: Long? = null,
    val localIp: String? = null,
    val localPort: Int? = null,
    val homeDomain: String? = null,
    val publicUserId: String? = null,
    val viaTransactionId: String? = null,
    val transactionId: String? = null,
    val startLine: String? = null,
    val headers: String? = null,
    val contentB64: String? = null,
    val reason: Int? = null,
)

interface LightOsTransportIpc {
    suspend fun manageSipDelegate(
        request: RcsTransportIpcMethods.RcsManageSipDelegate.Request,
    ): LightResult<RcsTransportIpcMethods.RcsManageSipDelegate.Response>

    suspend fun sendSipMessage(
        request: RcsTransportIpcMethods.RcsSendSipMessage.Request,
    ): LightResult<RcsTransportIpcMethods.RcsSendSipMessage.Response>

    suspend fun notifySipMessageReceived(
        request: RcsTransportIpcMethods.RcsNotifySipMessageReceived.Request,
    ): LightResult<Unit>

    suspend fun notifySipMessageReceiveError(
        request: RcsTransportIpcMethods.RcsNotifySipMessageReceiveError.Request,
    ): LightResult<Unit>

    suspend fun cleanupSipSession(
        request: RcsTransportIpcMethods.RcsCleanupSipSession.Request,
    ): LightResult<Unit>

    suspend fun manageMsrpTunnel(
        request: RcsTransportIpcMethods.RcsManageMsrpTunnel.Request,
    ): LightResult<RcsTransportIpcMethods.RcsManageMsrpTunnel.Response>
}

object DefaultLightOsTransportIpc : LightOsTransportIpc {
    private val timeout = 3.seconds

    override suspend fun manageSipDelegate(
        request: RcsTransportIpcMethods.RcsManageSipDelegate.Request,
    ): LightResult<RcsTransportIpcMethods.RcsManageSipDelegate.Response> = safeCall {
        callRemoteServiceMethod(RcsTransportIpcMethods.RcsManageSipDelegate, request, timeout)
    }

    override suspend fun sendSipMessage(
        request: RcsTransportIpcMethods.RcsSendSipMessage.Request,
    ): LightResult<RcsTransportIpcMethods.RcsSendSipMessage.Response> = safeCall {
        callRemoteServiceMethod(RcsTransportIpcMethods.RcsSendSipMessage, request, timeout)
    }

    override suspend fun notifySipMessageReceived(
        request: RcsTransportIpcMethods.RcsNotifySipMessageReceived.Request,
    ): LightResult<Unit> = safeCall {
        callRemoteServiceMethod(RcsTransportIpcMethods.RcsNotifySipMessageReceived, request, timeout)
    }

    override suspend fun notifySipMessageReceiveError(
        request: RcsTransportIpcMethods.RcsNotifySipMessageReceiveError.Request,
    ): LightResult<Unit> = safeCall {
        callRemoteServiceMethod(RcsTransportIpcMethods.RcsNotifySipMessageReceiveError, request, timeout)
    }

    override suspend fun cleanupSipSession(
        request: RcsTransportIpcMethods.RcsCleanupSipSession.Request,
    ): LightResult<Unit> = safeCall {
        callRemoteServiceMethod(RcsTransportIpcMethods.RcsCleanupSipSession, request, timeout)
    }

    override suspend fun manageMsrpTunnel(
        request: RcsTransportIpcMethods.RcsManageMsrpTunnel.Request,
    ): LightResult<RcsTransportIpcMethods.RcsManageMsrpTunnel.Response> = safeCall {
        callRemoteServiceMethod(RcsTransportIpcMethods.RcsManageMsrpTunnel, request, timeout)
    }

    private suspend fun <T> safeCall(block: suspend () -> LightResult<T>): LightResult<T> =
        runCatching { block() }.getOrElse {
            LightResult.Error(LightResult.ErrorCode.Unknown, it.message ?: "LightOS IMS IPC unavailable")
        }
}

/**
 * Carrier IMS [RcsTransport] targeting Deliverable B's `com.lightos` (`uid=1000`) AOSP
 * `SipDelegate` + IMS-PDN Loopback MSRP Proxy + `PUSH_INSTANCE_LOCAL` async event pipeline.
 *
 * On unmodified `light-sdk v0.4.2`, gracefully reports [TransportState.UNSUPPORTED] without
 * crashing or throwing uncaught exceptions.
 */
class LightOsImsBridgeTransport(
    subscriptionId: Int = 0,
    private val ipc: LightOsTransportIpc = DefaultLightOsTransportIpc,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val provisioningIpc: LightOsProvisioningIpc? = null,
) : RcsTransport {

    companion object {
        val UP30_FEATURE_TAGS: List<String> = listOf(
            """+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.msg"""",
            """+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.largemsg"""",
            """+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session"""",
            """+g.3gpp.iari-ref="urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.fthttp"""",
            """+g.3gpp.iari-ref="urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.geopush"""",
        )
        private const val TX_ACK_TIMEOUT_MS: Long = 10_000L

        private val json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
        }
    }

    private val _state = MutableStateFlow(TransportState.UNSUPPORTED)
    override val state: StateFlow<TransportState> = _state.asStateFlow()

    private val _incomingEvents = MutableSharedFlow<IncomingTransportEvent>(extraBufferCapacity = 128)
    override val incomingEvents: Flow<IncomingTransportEvent> = _incomingEvents.asSharedFlow()

    private val cseqCounter = AtomicInteger(1)
    private val pendingTx = ConcurrentHashMap<String, CompletableDeferred<SendOutcome>>()
    private val msrpSession = MsrpTlsSession(
        tlsConfig = TlsConfig(mode = ProvisioningMode.LIGHTOS_CARRIER_IMS, labCaPem = null),
    )

    @Volatile
    private var activeSubscriptionId: Int = subscriptionId.coerceAtLeast(0)

    val currentSubscriptionId: Int
        get() = activeSubscriptionId

    /** Updates the active non-negative SIM subscription ID (e.g., from `RcsGetSubscriptionInfo`). */
    fun updateSubscriptionId(newSubscriptionId: Int) {
        require(newSubscriptionId >= 0) { "subscriptionId must be non-negative: $newSubscriptionId" }
        activeSubscriptionId = newSubscriptionId
    }

    /**
     * Queries Deliverable B's `RcsGetSubscriptionInfo` IPC and updates [currentSubscriptionId]
     * whenever the server returns a valid non-negative subscription ID.
     */
    suspend fun refreshSubscriptionInfo(
        source: LightOsProvisioningIpc = provisioningIpc ?: DefaultLightOsProvisioningIpc,
    ): LightResult<RcsProvisioningIpcMethods.RcsGetSubscriptionInfo.Response> {
        val res = source.getSubscriptionInfo()
        if (res is LightResult.Success && res.data.subscriptionId >= 0) {
            activeSubscriptionId = res.data.subscriptionId
        }
        return res
    }

    @Volatile
    private var activeConfig: RcsProvisioningConfig? = null

    @Volatile
    private var activeDelegateId: String? = null

    @Volatile
    private var currentConfigVersion: Long = 0L

    @Volatile
    private var localIp: String = "127.0.0.1"

    @Volatile
    private var localPort: Int = 5060

    override suspend fun connect(config: RcsProvisioningConfig): Result<Unit> {
        _state.value = TransportState.CONNECTING
        provisioningIpc?.let { refreshSubscriptionInfo(it) }
        val result = ipc.manageSipDelegate(
            RcsTransportIpcMethods.RcsManageSipDelegate.Request(
                subscriptionId = activeSubscriptionId,
                action = "CREATE",
                featureTags = UP30_FEATURE_TAGS,
                maxUdpPayloadSizeBytes = DirectSipMsrpTransport.PAGER_MODE_MAX_BYTES,
            ),
        )
        return when (result) {
            is LightResult.Success -> {
                if (!result.data.queued) {
                    _state.value = TransportState.UNSUPPORTED
                    return Result.failure(UnsupportedOperationException("SipDelegate creation rejected by LightOS"))
                }
                activeConfig = config
                activeDelegateId = result.data.delegateId
                Result.success(Unit)
            }
            is LightResult.Error -> {
                _state.value = TransportState.UNSUPPORTED
                Result.failure(
                    UnsupportedOperationException(
                        "LightOS carrier IMS SipDelegate requires Deliverable B PR-2 (${result.code}: ${result.extra ?: "unavailable"})",
                    ),
                )
            }
        }
    }

    override suspend fun disconnect() {
        val delegateId = activeDelegateId
        if (delegateId != null) {
            ipc.manageSipDelegate(
                RcsTransportIpcMethods.RcsManageSipDelegate.Request(
                    subscriptionId = activeSubscriptionId,
                    action = "DESTROY",
                    featureTags = emptyList(),
                ),
            )
        }
        activeDelegateId = null
        activeConfig = null
        msrpSession.close()
        pendingTx.forEach { (txId, deferred) ->
            if (pendingTx.remove(txId, deferred)) {
                deferred.complete(SendOutcome.RetryableError(null, "IMS bridge disconnected"))
            }
        }
        _state.value = TransportState.OFFLINE
    }

    override suspend fun send(frame: OutboundRcsFrame): SendOutcome {
        val delegateId = activeDelegateId
        val cfg = activeConfig
        if (_state.value == TransportState.UNSUPPORTED || delegateId == null || cfg == null) {
            return SendOutcome.PermanentError(
                501,
                "LightOS IMS bridge unsupported on unmodified light-sdk v0.4.2",
            )
        }

        if (frame.cpimBytes.size > DirectSipMsrpTransport.PAGER_MODE_MAX_BYTES) {
            return sendOverImsMsrpTunnel(delegateId, cfg, frame)
        }

        if (frame.cpimBytes.size > RcsTransportIpcMethods.MAX_RAW_CONTENT_BYTES) {
            return SendOutcome.PermanentError(413, "SIP payload exceeds 36 KiB Binder IPC cap")
        }

        val txId = UUID.randomUUID().toString()
        val sipReq = SipCodec.buildMessageRequest(
            destinationUri = frame.destinationUri,
            fromSipUri = cfg.impuSipUri,
            localContactHost = localIp,
            localContactPort = localPort,
            callId = SipCodec.newCallId(cfg.homeDomain),
            cseq = cseqCounter.getAndIncrement(),
            contributionId = frame.contributionId,
            contentType = frame.contentType,
            body = frame.cpimBytes,
        )
        val startLine = "${sipReq.method} ${sipReq.requestUri} ${sipReq.sipVersion}"
        val headerSection = sipReq.headers.joinToString("\r\n") { "${it.name}: ${it.value}" }
        val contentB64 = Base64.getEncoder().encodeToString(frame.cpimBytes)

        if (headerSection.toByteArray(Charsets.UTF_8).size > RcsTransportIpcMethods.MAX_HEADER_SECTION_BYTES ||
            contentB64.length > RcsTransportIpcMethods.MAX_CONTENT_BASE64_BYTES
        ) {
            return SendOutcome.PermanentError(413, "SIP message exceeds 64 KiB Binder transaction cap")
        }

        val ipcReq = RcsTransportIpcMethods.RcsSendSipMessage.Request(
            delegateId = delegateId,
            configVersion = currentConfigVersion,
            transactionId = txId,
            startLine = startLine,
            headerSection = headerSection,
            contentBase64 = contentB64,
        )
        val encodedLen = RcsTransportIpcMethods.RcsSendSipMessage.encodeRequest(ipcReq).toByteArray(Charsets.UTF_8).size
        if (encodedLen > RcsTransportIpcMethods.MAX_TOTAL_BINDER_JSON_BYTES) {
            return SendOutcome.PermanentError(413, "Encoded RcsSendSipMessage JSON ($encodedLen B) exceeds 64 KiB cap")
        }

        val ackDeferred = CompletableDeferred<SendOutcome>()
        pendingTx[txId] = ackDeferred
        return try {
            when (val res = ipc.sendSipMessage(ipcReq)) {
                is LightResult.Success -> {
                    if (!res.data.queued) {
                        SendOutcome.RetryableError(null, "LightOS IMS SipDelegate did not queue SIP message")
                    } else {
                        withTimeout(TX_ACK_TIMEOUT_MS) { ackDeferred.await() }
                    }
                }
                is LightResult.Error -> {
                    if (res.code == LightResult.ErrorCode.NoPermission) {
                        SendOutcome.PermanentError(403, "Caller unauthorized for rcs-messaging capability")
                    } else {
                        SendOutcome.RetryableError(null, "RcsSendSipMessage IPC error: ${res.code}")
                    }
                }
            }
        } catch (_: Throwable) {
            SendOutcome.RetryableError(408, "Timed out awaiting async sip_tx_ack")
        } finally {
            pendingTx.remove(txId, ackDeferred)
        }
    }

    override suspend fun sendImdn(
        targetMessageId: String,
        toUri: String,
        type: ImdnType,
    ): SendOutcome {
        val cfg = activeConfig
            ?: return SendOutcome.PermanentError(501, "LightOS IMS bridge not registered")
        val nowMs = clockMs()
        val imdnXml = CpimImdnCodec.encodeImdnXml(
            ImdnNotification(targetMessageId, CpimImdnCodec.formatIsoUtc(nowMs), type),
        ).toByteArray(Charsets.UTF_8)
        val cpim = CpimImdnCodec.encodeCpim(
            CpimMessage(
                from = cfg.impuSipUri,
                to = listOf(toUri),
                dateTimeIso = CpimImdnCodec.formatIsoUtc(nowMs),
                messageId = UUID.randomUUID().toString(),
                requestedImdn = emptySet(),
                innerContentType = CpimImdnCodec.CONTENT_TYPE_IMDN_XML,
                body = imdnXml,
            ),
        )
        return send(
            OutboundRcsFrame(
                messageId = UUID.randomUUID().toString(),
                contributionId = targetMessageId,
                destinationUri = toUri,
                contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
                cpimBytes = cpim,
                requestDeliveryReport = false,
                requestReadReport = false,
            ),
        )
    }

    override suspend fun sendTyping(
        contributionId: String,
        toUri: String,
        isComposing: Boolean,
    ) {
        val cfg = activeConfig ?: return
        val nowMs = clockMs()
        val xml = CpimImdnCodec.encodeIsComposingXml(isComposing).toByteArray(Charsets.UTF_8)
        val cpim = CpimImdnCodec.encodeCpim(
            CpimMessage(
                from = cfg.impuSipUri,
                to = listOf(toUri),
                dateTimeIso = CpimImdnCodec.formatIsoUtc(nowMs),
                messageId = UUID.randomUUID().toString(),
                requestedImdn = emptySet(),
                innerContentType = CpimImdnCodec.CONTENT_TYPE_ISCOMPOSING_XML,
                body = xml,
            ),
        )
        runCatching {
            send(
                OutboundRcsFrame(
                    messageId = UUID.randomUUID().toString(),
                    contributionId = contributionId,
                    destinationUri = toUri,
                    contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
                    cpimBytes = cpim,
                    requestDeliveryReport = false,
                    requestReadReport = false,
                ),
            )
        }
    }

    /**
     * In carrier IMS mode, incoming messages arrive directly via baseband IMS paging over
     * `PUSH_INSTANCE_LOCAL`, so HTTP mailbox drain is a no-op returning 0.
     */
    override suspend fun drainPendingMailbox(config: RcsProvisioningConfig): Int = 0

    /**
     * Processes typed JSON payloads pushed from `com.lightos` over `PUSH_INSTANCE_LOCAL` (Spec §3.2).
     */
    suspend fun handleLocalPushEvent(payload: ByteArray) {
        val envelope = runCatching {
            json.decodeFromString(LocalImsEventEnvelope.serializer(), String(payload, Charsets.UTF_8))
        }.getOrNull() ?: return

        when (envelope.type) {
            "sip_delegate_created" -> {
                activeDelegateId = envelope.delegateId
            }
            "sip_config_changed" -> {
                envelope.configVersion?.let { currentConfigVersion = it }
                envelope.localIp?.let { localIp = it }
                envelope.localPort?.let { localPort = it }
                _state.value = TransportState.REGISTERED
            }
            "sip_feature_tags_changed" -> {
                if (activeDelegateId == envelope.delegateId) {
                    _state.value = TransportState.REGISTERED
                }
            }
            "sip_tx_ack" -> {
                val txId = envelope.transactionId ?: return
                pendingTx.remove(txId)?.complete(SendOutcome.Accepted(200, clockMs()))
            }
            "sip_tx_failed" -> {
                val txId = envelope.transactionId ?: return
                val reason = envelope.reason ?: 0
                pendingTx.remove(txId)?.complete(
                    SendOutcome.RetryableError(reason, "SipDelegate tx failed (reason=$reason)"),
                )
            }
            "sip_rx" -> {
                handleInboundSipRx(envelope)
            }
            "sip_delegate_destroyed" -> {
                if (activeDelegateId == envelope.delegateId) {
                    activeDelegateId = null
                    _state.value = TransportState.OFFLINE
                }
            }
        }
    }

    private suspend fun sendOverImsMsrpTunnel(
        delegateId: String,
        cfg: RcsProvisioningConfig,
        frame: OutboundRcsFrame,
    ): SendOutcome {
        val remoteHost = cfg.msrpRelayHost ?: cfg.sipProxyHost
        val remotePort = cfg.msrpRelayPort ?: DirectSipMsrpTransport.DEFAULT_MSRP_PORT
        val openResult = ipc.manageMsrpTunnel(
            RcsTransportIpcMethods.RcsManageMsrpTunnel.Request(
                delegateId = delegateId,
                action = "OPEN",
                remoteHost = remoteHost,
                remotePort = remotePort,
            ),
        )
        val tunnel = when (openResult) {
            is LightResult.Success -> openResult.data
            is LightResult.Error -> {
                return SendOutcome.RetryableError(null, "RcsManageMsrpTunnel OPEN failed: ${openResult.code}")
            }
        }
        val loopbackPort = tunnel.loopbackPort
            ?: return SendOutcome.RetryableError(null, "RcsManageMsrpTunnel did not return loopbackPort")
        val bearerHex = tunnel.sessionBearerHex
            ?: return SendOutcome.RetryableError(null, "RcsManageMsrpTunnel did not return sessionBearerHex")

        return try {
            val conn = msrpSession.connectViaLoopbackTunnel(
                loopbackPort = loopbackPort,
                remoteHost = remoteHost,
                remotePort = remotePort,
                sessionBearerHex = bearerHex,
            )
            if (conn.isFailure) {
                return SendOutcome.RetryableError(null, "IMS MSRP loopback connect failed")
            }
            val toPath = "msrps://$remoteHost:$remotePort/${frame.contributionId};tcp"
            val fromPath = "msrps://${cfg.homeDomain}:$remotePort/${cfg.msisdnE164.removePrefix("+")};tcp"
            val sent = msrpSession.sendMessage(
                toPath = toPath,
                fromPath = fromPath,
                messageId = frame.messageId,
                contentType = frame.contentType,
                payload = frame.cpimBytes,
            )
            if (sent.isSuccess) {
                SendOutcome.Accepted(200, clockMs())
            } else {
                SendOutcome.RetryableError(null, "IMS MSRP send failed: ${sent.exceptionOrNull()?.message}")
            }
        } finally {
            msrpSession.close()
            ipc.manageMsrpTunnel(
                RcsTransportIpcMethods.RcsManageMsrpTunnel.Request(
                    delegateId = delegateId,
                    action = "CLOSE",
                    tunnelId = tunnel.tunnelId,
                ),
            )
        }
    }

    private suspend fun handleInboundSipRx(envelope: LocalImsEventEnvelope) {
        val viaTx = envelope.viaTransactionId ?: return
        val delegateId = envelope.delegateId
        val startLine = envelope.startLine ?: return
        val headersText = envelope.headers.orEmpty()
        val bodyBytes = envelope.contentB64?.takeIf { it.isNotEmpty() }?.let {
            runCatching { Base64.getDecoder().decode(it) }.getOrNull()
        } ?: ByteArray(0)

        val wireSip = buildString {
            append(startLine).append("\r\n")
            if (headersText.isNotEmpty()) {
                append(headersText.trimEnd('\r', '\n')).append("\r\n")
            }
            append("Content-Length: ").append(bodyBytes.size).append("\r\n\r\n")
        }.toByteArray(Charsets.ISO_8859_1) + bodyBytes

        val parsed = SipCodec.parse(wireSip)
        if (parsed !is SipParseResult.Ok || parsed.message !is SipRequest) {
            ipc.notifySipMessageReceiveError(
                RcsTransportIpcMethods.RcsNotifySipMessageReceiveError.Request(delegateId, viaTx, 1),
            )
            return
        }

        val req = parsed.message
        ipc.notifySipMessageReceived(
            RcsTransportIpcMethods.RcsNotifySipMessageReceived.Request(delegateId, viaTx),
        )

        if (!req.method.equals("MESSAGE", ignoreCase = true)) return
        val cpim = CpimImdnCodec.decodeCpim(req.body) ?: return
        val innerType = cpim.innerContentType.substringBefore(';').trim().lowercase()
        val contributionId = req.header("Contribution-ID")
            ?: req.header("Conversation-ID")
            ?: req.callId
            ?: UUID.randomUUID().toString()
        val nowMs = clockMs()

        when (innerType) {
            CpimImdnCodec.CONTENT_TYPE_IMDN_XML -> {
                val imdn = CpimImdnCodec.decodeImdnXml(cpim.body) ?: return
                _incomingEvents.emit(
                    IncomingTransportEvent.DeliveryReportReceived(
                        targetMessageId = imdn.messageId,
                        fromSipUri = cpim.from,
                        type = imdn.type,
                        timestampEpochMs = CpimImdnCodec.parseIsoUtcToEpochMs(imdn.dateTimeIso, nowMs),
                    ),
                )
            }
            CpimImdnCodec.CONTENT_TYPE_ISCOMPOSING_XML -> {
                val comp = CpimImdnCodec.decodeIsComposingXml(cpim.body) ?: return
                _incomingEvents.emit(
                    IncomingTransportEvent.TypingIndicatorReceived(
                        contributionId = contributionId,
                        fromSipUri = cpim.from,
                        isComposing = comp.isComposing,
                        refreshSeconds = comp.refreshSeconds,
                    ),
                )
            }
            else -> {
                _incomingEvents.emit(
                    IncomingTransportEvent.MessageReceived(
                        messageId = cpim.messageId.ifBlank { UUID.randomUUID().toString() },
                        contributionId = contributionId,
                        senderSipUri = cpim.from,
                        recipientUris = cpim.to,
                        isGroup = cpim.to.size > 1,
                        contentType = cpim.innerContentType,
                        payload = cpim.body,
                        sentAtEpochMs = CpimImdnCodec.parseIsoUtcToEpochMs(cpim.dateTimeIso, nowMs),
                        requestedImdn = cpim.requestedImdn,
                    ),
                )
            }
        }
    }
}
