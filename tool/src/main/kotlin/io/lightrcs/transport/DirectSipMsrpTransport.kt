package io.lightrcs.transport

import androidx.annotation.Keep
import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.provisioning.RcsProvisioningConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Credentials
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

@Keep
@Serializable
internal data class MailboxDrainResponse(
    val items: List<MailboxDrainItem> = emptyList(),
)

@Keep
@Serializable
internal data class MailboxDrainItem(
    val itemId: String? = null,
    val messageId: String,
    val contributionId: String,
    val senderSipUri: String,
    val recipientUris: List<String> = emptyList(),
    val isGroup: Boolean = false,
    val contentType: String = CpimImdnCodec.CONTENT_TYPE_CPIM,
    val payloadBase64: String,
    val sentAtEpochMs: Long = 0L,
)

@Keep
@Serializable
internal data class MailboxAckRequest(
    val impuSipUri: String,
    val ids: List<String>,
    val itemIds: List<String>,
    val messageIds: List<String>,
)

/**
 * Decoded record returned by [DirectSipMsrpTransport.fetchPendingMailbox] for two-phase
 * durable persistence prior to calling [DirectSipMsrpTransport.ackPendingMailbox].
 */
@Keep
data class MailboxRecord(
    val itemId: String,
    val messageId: String,
    val contributionId: String,
    val senderSipUri: String,
    val recipientUris: List<String>,
    val isGroup: Boolean,
    val contentType: String,
    val rawBody: ByteArray,
    val sentAtEpochMs: Long,
) {
    override fun equals(other: Any?): Boolean =
        other is MailboxRecord &&
            itemId == other.itemId &&
            messageId == other.messageId &&
            contributionId == other.contributionId &&
            senderSipUri == other.senderSipUri &&
            recipientUris == other.recipientUris &&
            isGroup == other.isGroup &&
            contentType == other.contentType &&
            rawBody.contentEquals(other.rawBody) &&
            sentAtEpochMs == other.sentAtEpochMs

    override fun hashCode(): Int {
        var result = itemId.hashCode()
        result = 31 * result + messageId.hashCode()
        result = 31 * result + contributionId.hashCode()
        result = 31 * result + senderSipUri.hashCode()
        result = 31 * result + recipientUris.hashCode()
        result = 31 * result + isGroup.hashCode()
        result = 31 * result + contentType.hashCode()
        result = 31 * result + rawBody.contentHashCode()
        result = 31 * result + sentAtEpochMs.hashCode()
        return result
    }
}

/**
 * Direct SIP/TLS + MSRP/TLS + HTTPS `/mailbox/drain` implementation of [RcsTransport] for
 * [ProvisioningMode.DOCKER_LAB] (and open-OTT RCS servers).
 *
 * Transport routing (Spec §2.3.B):
 * - `<= 1,300 B` CPIM body -> RFC 3261 pager-mode SIP `MESSAGE` over [SipTlsClient] (`5061/tcp`).
 * - `> 1,300 B` CPIM body (large messages, MLS Welcomes/Commits, groups) -> RFC 4975 session-mode
 *   MSRP/TLS over [MsrpTlsSession] (`2855/tcp`), chunked in `2 KiB` frames.
 * - Offline wakeup -> [drainPendingMailbox] over TLS 1.3 HTTPS (`OkHttp 5.3.2`).
 */
class DirectSipMsrpTransport(
    private val mode: ProvisioningMode = ProvisioningMode.DOCKER_LAB,
    private val labCaPem: String? = null,
    private val idleTeardownMs: Long = SipTlsClient.DEFAULT_IDLE_TEARDOWN_MS,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    private val httpClientOverride: OkHttpClient? = null,
    private val sipClientFactory: ((TlsConfig) -> SipTlsClient)? = null,
    private val msrpSessionFactory: ((TlsConfig) -> MsrpTlsSession)? = null,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val onMailboxBatchPersisted: (suspend (List<String>) -> Boolean)? = null,
) : RcsTransport {

    companion object {
        const val PAGER_MODE_MAX_BYTES: Int = 1_300
        const val DEFAULT_MSRP_PORT: Int = 2_855
        const val HEADER_GROUP_ID: String = "X-LightRCS-Group-Id"
        const val HEADER_GROUP_MEMBERS: String = "X-LightRCS-Group-Members"
        const val HEADER_DELIVERY_MODE: String = "X-LightRCS-Delivery"
        const val HEADER_CONTRIBUTION_ID: String = "X-LightRCS-Contribution-ID"
        const val HEADER_SIP_URI: String = "X-LightRCS-SIP-URI"
        const val HEADER_RECIPIENT: String = "X-LightRCS-Recipient"
        const val DELIVERY_MODE_MAILBOX: String = "mailbox"
        private const val MAX_MAILBOX_RESPONSE_BYTES: Int = 4 * 1024 * 1024
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        private val json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
        }

        internal fun isGroupDestinationUri(uri: String): Boolean {
            val normalized = uri.trim().lowercase()
            return normalized.startsWith("sip:group-") || normalized.startsWith("sips:group-")
        }
    }

    private val tlsConfig = TlsConfig(
        mode = mode,
        labCaPem = labCaPem,
        connectTimeoutMs = TlsSocketFactory.DEFAULT_CONNECT_TIMEOUT_MS,
        readTimeoutMs = TlsSocketFactory.DEFAULT_READ_TIMEOUT_MS,
    )

    private val sipClient: SipTlsClient by lazy {
        sipClientFactory?.invoke(tlsConfig) ?: SipTlsClient(
            tlsConfig = tlsConfig,
            idleTeardownMs = idleTeardownMs,
            scope = scope,
        )
    }

    private val msrpSession: MsrpTlsSession by lazy {
        msrpSessionFactory?.invoke(tlsConfig) ?: MsrpTlsSession(
            tlsConfig = tlsConfig,
            idleTeardownMs = idleTeardownMs,
            scope = scope,
        )
    }

    private val httpClient: OkHttpClient by lazy {
        httpClientOverride ?: TlsSocketFactory.buildOkHttpClient(tlsConfig)
    }

    private val connectMutex = Mutex()
    private val cseqCounter = AtomicInteger(1)
    private var activeConfig: RcsProvisioningConfig? = null
    private var registerCallId: String? = null
    private var registerFromTag: String? = null
    private var inboundCollectorJob: Job? = null

    private val _state = MutableStateFlow(TransportState.OFFLINE)
    override val state: StateFlow<TransportState> = _state.asStateFlow()

    private val _incomingEvents = MutableSharedFlow<IncomingTransportEvent>(extraBufferCapacity = 128)
    override val incomingEvents: Flow<IncomingTransportEvent> = _incomingEvents.asSharedFlow()

    override suspend fun connect(config: RcsProvisioningConfig): Result<Unit> = connectMutex.withLock {
        _state.value = TransportState.CONNECTING
        val connectResult = sipClient.connect(
            host = config.sipProxyHost,
            port = config.sipProxyPort,
            sniHost = config.sipProxyHost,
        )
        if (connectResult.isFailure) {
            _state.value = TransportState.OFFLINE
            return@withLock connectResult
        }

        val callId = registerCallId ?: SipCodec.newCallId(config.homeDomain).also { registerCallId = it }
        val fromTag = registerFromTag ?: SipCodec.newTag().also { registerFromTag = it }

        return@withLock try {
            val resp = sipClient.sendRequestWithAuth(
                initialCSeq = cseqCounter.getAndAdd(2),
                username = config.impiAuthUser,
                password = config.sipAuthPassword,
            ) { cseq, authHeader ->
                SipCodec.buildRegisterRequest(
                    homeDomain = config.homeDomain,
                    impuSipUri = config.impuSipUri,
                    localContactHost = sipClient.localHostAddress,
                    localContactPort = sipClient.localPort,
                    callId = callId,
                    cseq = cseq,
                    expiresSec = config.validitySeconds.coerceIn(60L, 86_400L).toInt(),
                    fromTag = fromTag,
                    authorizationHeader = authHeader,
                )
            }

            when (resp.statusCode) {
                in 200..299 -> {
                    activeConfig = config
                    startInboundCollector(config)
                    _state.value = TransportState.REGISTERED
                    Result.success(Unit)
                }
                401, 403, 407 -> {
                    _state.value = TransportState.AUTH_FAILED
                    sipClient.close()
                    Result.failure(IOException("SIP REGISTER auth failed: ${resp.statusCode} ${resp.reasonPhrase}"))
                }
                else -> {
                    _state.value = TransportState.DEGRADED
                    Result.failure(IOException("SIP REGISTER rejected: ${resp.statusCode} ${resp.reasonPhrase}"))
                }
            }
        } catch (t: Throwable) {
            _state.value = TransportState.DEGRADED
            Result.failure(t)
        }
    }

    override suspend fun disconnect() = connectMutex.withLock {
        val cfg = activeConfig
        if (cfg != null && sipClient.isConnected) {
            runCatching {
                val callId = registerCallId ?: SipCodec.newCallId(cfg.homeDomain)
                val fromTag = registerFromTag ?: SipCodec.newTag()
                sipClient.sendRequestWithAuth(
                    initialCSeq = cseqCounter.getAndAdd(2),
                    username = cfg.impiAuthUser,
                    password = cfg.sipAuthPassword,
                    timeoutMs = 3_000L,
                ) { cseq, authHeader ->
                    SipCodec.buildRegisterRequest(
                        homeDomain = cfg.homeDomain,
                        impuSipUri = cfg.impuSipUri,
                        localContactHost = sipClient.localHostAddress,
                        localContactPort = sipClient.localPort,
                        callId = callId,
                        cseq = cseq,
                        expiresSec = 0,
                        fromTag = fromTag,
                        authorizationHeader = authHeader,
                    )
                }
            }
        }
        inboundCollectorJob?.cancel()
        inboundCollectorJob = null
        activeConfig = null
        sipClient.close()
        msrpSession.close()
        _state.value = TransportState.OFFLINE
    }

    /** Battery guard hook: tears down idle SIP/MSRP sockets 30 s after the UI pauses. */
    fun onAppPause() {
        sipClient.onAppPause()
        msrpSession.onAppPause()
    }

    fun onAppResume() {
        sipClient.onAppResume()
        msrpSession.onAppResume()
    }

    override suspend fun send(frame: OutboundRcsFrame): SendOutcome =
        send(frame, extraHeaders = emptyMap())

    /**
     * Sends [frame] with optional transport-level [extraHeaders] (e.g., `X-LightRCS-Group-Id`,
     * `X-LightRCS-Group-Members`). Group frames and payloads `> 1,300 B` always route via the
     * ephemeral MSRP Focus session (`closeAfterSend = true`).
     */
    suspend fun send(
        frame: OutboundRcsFrame,
        extraHeaders: Map<String, String>,
    ): SendOutcome {
        val cfg = activeConfig
            ?: return SendOutcome.RetryableError(null, "Transport is not connected")

        return if (shouldRouteViaMsrp(frame, extraHeaders)) {
            sendSessionModeMsrp(cfg, frame, extraHeaders)
        } else {
            sendPagerModeSip(cfg, frame)
        }
    }

    internal fun shouldRouteViaMsrp(
        frame: OutboundRcsFrame,
        extraHeaders: Map<String, String> = emptyMap(),
    ): Boolean {
        if (frame.cpimBytes.size > PAGER_MODE_MAX_BYTES) return true
        if (isGroupDestinationUri(frame.destinationUri)) return true
        if (extraHeaders.keys.any {
                it.equals(HEADER_GROUP_ID, ignoreCase = true) ||
                    it.equals(HEADER_GROUP_MEMBERS, ignoreCase = true)
            }
        ) {
            return true
        }
        val cpim = CpimImdnCodec.decodeCpim(frame.cpimBytes) ?: return false
        if (cpim.to.size > 1 || cpim.to.any { isGroupDestinationUri(it) }) return true
        return cpim.extraHeaders.keys.any {
            it.equals(HEADER_GROUP_ID, ignoreCase = true) ||
                it.equals(HEADER_GROUP_MEMBERS, ignoreCase = true)
        }
    }

    internal fun buildMsrpOutboundHeaders(
        cfg: RcsProvisioningConfig,
        frame: OutboundRcsFrame,
        callerExtraHeaders: Map<String, String> = emptyMap(),
    ): Map<String, String> {
        val headers = LinkedHashMap<String, String>()
        val cpim = CpimImdnCodec.decodeCpim(frame.cpimBytes)
        val cpimGroupId = cpim?.extraHeaders?.entries
            ?.firstOrNull { it.key.equals(HEADER_GROUP_ID, ignoreCase = true) }?.value
        val cpimGroupMembers = cpim?.extraHeaders?.entries
            ?.firstOrNull { it.key.equals(HEADER_GROUP_MEMBERS, ignoreCase = true) }?.value
        val callerGroupId = callerExtraHeaders.entries
            .firstOrNull { it.key.equals(HEADER_GROUP_ID, ignoreCase = true) }?.value
        val callerGroupMembers = callerExtraHeaders.entries
            .firstOrNull { it.key.equals(HEADER_GROUP_MEMBERS, ignoreCase = true) }?.value

        val isGroup = isGroupDestinationUri(frame.destinationUri) ||
            !callerGroupId.isNullOrBlank() ||
            !callerGroupMembers.isNullOrBlank() ||
            !cpimGroupId.isNullOrBlank() ||
            !cpimGroupMembers.isNullOrBlank() ||
            (cpim != null && (cpim.to.size > 1 || cpim.to.any { isGroupDestinationUri(it) }))

        headers[HEADER_DELIVERY_MODE] = DELIVERY_MODE_MAILBOX
        headers[HEADER_CONTRIBUTION_ID] = frame.contributionId
        headers[HEADER_SIP_URI] = cfg.impuSipUri

        if (isGroup) {
            headers[HEADER_GROUP_ID] = callerGroupId ?: cpimGroupId ?: frame.contributionId
            val members = callerGroupMembers ?: cpimGroupMembers
            if (!members.isNullOrBlank()) {
                headers[HEADER_GROUP_MEMBERS] = members
            }
        } else {
            headers[HEADER_RECIPIENT] = frame.destinationUri
        }

        for ((k, v) in callerExtraHeaders) {
            if (k.equals("X-LightRCS-Live-Reader", ignoreCase = true)) continue
            if (!headers.containsKey(k)) {
                headers[k] = v
            }
        }
        return headers
    }

    override suspend fun sendImdn(
        targetMessageId: String,
        toUri: String,
        type: ImdnType,
    ): SendOutcome {
        val cfg = activeConfig
            ?: return SendOutcome.RetryableError(null, "Transport is not connected")
        val nowMs = clockMs()
        val imdnXml = CpimImdnCodec.encodeImdnXml(
            ImdnNotification(
                messageId = targetMessageId,
                dateTimeIso = CpimImdnCodec.formatIsoUtc(nowMs),
                type = type,
            ),
        ).toByteArray(Charsets.UTF_8)

        val cpimBytes = CpimImdnCodec.encodeCpim(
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
                cpimBytes = cpimBytes,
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
        val xmlBytes = CpimImdnCodec.encodeIsComposingXml(isComposing).toByteArray(Charsets.UTF_8)
        val cpimBytes = CpimImdnCodec.encodeCpim(
            CpimMessage(
                from = cfg.impuSipUri,
                to = listOf(toUri),
                dateTimeIso = CpimImdnCodec.formatIsoUtc(nowMs),
                messageId = UUID.randomUUID().toString(),
                requestedImdn = emptySet(),
                innerContentType = CpimImdnCodec.CONTENT_TYPE_ISCOMPOSING_XML,
                body = xmlBytes,
            ),
        )
        runCatching {
            sendPagerModeSip(
                cfg,
                OutboundRcsFrame(
                    messageId = UUID.randomUUID().toString(),
                    contributionId = contributionId,
                    destinationUri = toUri,
                    contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
                    cpimBytes = cpimBytes,
                    requestDeliveryReport = false,
                    requestReadReport = false,
                ),
            )
        }
    }

    internal fun buildMailboxDrainUrl(config: RcsProvisioningConfig): HttpUrl? {
        val drainUrl = config.mailboxDrainUrl ?: return null
        val parsed = drainUrl.toHttpUrlOrNull() ?: return null
        if (!parsed.isHttps) return null
        return parsed.newBuilder()
            .setQueryParameter("impu", config.impuSipUri)
            .setQueryParameter("ack", "false")
            .build()
    }

    internal fun buildMailboxAckUrl(config: RcsProvisioningConfig): HttpUrl? {
        val drainUrl = config.mailboxDrainUrl ?: return null
        val parsed = drainUrl.toHttpUrlOrNull() ?: return null
        if (!parsed.isHttps) return null
        val builder = parsed.newBuilder().encodedQuery(null)
        val segments = parsed.pathSegments
        if (segments.isNotEmpty() && segments.last().equals("drain", ignoreCase = true)) {
            builder.setPathSegment(segments.lastIndex, "ack")
        } else {
            builder.addPathSegment("ack")
        }
        return builder.build()
    }

    /**
     * Phase 1 of two-phase mailbox drain: fetches queued offline messages using `ack=false`
     * so nothing is deleted server-side until callers persist them and invoke [ackPendingMailbox].
     */
    suspend fun fetchPendingMailbox(config: RcsProvisioningConfig): List<MailboxRecord> {
        val url = buildMailboxDrainUrl(config) ?: return emptyList()
        val reqBuilder = Request.Builder()
            .url(url)
            .get()
            .header("Accept", "application/json")
        if (!config.sipAuthPassword.isNullOrEmpty()) {
            reqBuilder.header("Authorization", Credentials.basic(config.impiAuthUser, config.sipAuthPassword))
        }

        return withContext(Dispatchers.IO) {
            try {
                httpClient.newCall(reqBuilder.build()).execute().use { response ->
                    if (!response.isSuccessful) return@use emptyList()
                    val rawBytes = readBoundedBytes(response.body.byteStream(), MAX_MAILBOX_RESPONSE_BYTES)
                        ?: return@use emptyList()
                    if (rawBytes.isEmpty()) return@use emptyList()
                    val payload = json.decodeFromString(
                        MailboxDrainResponse.serializer(),
                        String(rawBytes, Charsets.UTF_8),
                    )
                    val decoder = Base64.getDecoder()
                    val out = ArrayList<MailboxRecord>(payload.items.size)
                    for (item in payload.items) {
                        val decodedBytes = runCatching { decoder.decode(item.payloadBase64) }.getOrNull()
                            ?: continue
                        out.add(
                            MailboxRecord(
                                itemId = item.itemId?.takeIf { it.isNotBlank() } ?: item.messageId,
                                messageId = item.messageId,
                                contributionId = item.contributionId,
                                senderSipUri = item.senderSipUri,
                                recipientUris = item.recipientUris.ifEmpty { listOf(config.impuSipUri) },
                                isGroup = item.isGroup,
                                contentType = item.contentType,
                                rawBody = decodedBytes,
                                sentAtEpochMs = item.sentAtEpochMs.takeIf { it > 0L } ?: clockMs(),
                            ),
                        )
                    }
                    out
                }
            } catch (_: Throwable) {
                emptyList()
            }
        }
    }

    /**
     * Phase 2 of two-phase mailbox drain: explicitly acknowledges [ids] via `POST /mailbox/ack`
     * ONLY after the messages have been decoded/persisted locally.
     */
    suspend fun ackPendingMailbox(
        config: RcsProvisioningConfig,
        ids: List<String>,
    ): Result<Unit> {
        if (ids.isEmpty()) return Result.success(Unit)
        val ackUrl = buildMailboxAckUrl(config)
            ?: return Result.failure(IllegalStateException("mailboxDrainUrl must be configured with HTTPS"))

        val bodyJson = json.encodeToString(
            MailboxAckRequest.serializer(),
            MailboxAckRequest(
                impuSipUri = config.impuSipUri,
                ids = ids,
                itemIds = ids,
                messageIds = ids,
            ),
        )
        val reqBuilder = Request.Builder()
            .url(ackUrl)
            .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
            .header("Accept", "application/json")
        if (!config.sipAuthPassword.isNullOrEmpty()) {
            reqBuilder.header("Authorization", Credentials.basic(config.impiAuthUser, config.sipAuthPassword))
        }

        return withContext(Dispatchers.IO) {
            runCatching {
                httpClient.newCall(reqBuilder.build()).execute().use { response ->
                    if (!response.isSuccessful) {
                        throw IOException("Mailbox ack failed with HTTP ${response.code}")
                    }
                }
            }
        }
    }

    /**
     * Decodes a [MailboxRecord] into an [IncomingTransportEvent] without emitting it, enabling
     * two-phase Room persistence before invoking [ackPendingMailbox].
     */
    fun decodeMailboxRecord(record: MailboxRecord): IncomingTransportEvent? =
        decodeInboundPayload(
            fallbackMessageId = record.messageId,
            contributionId = record.contributionId,
            senderSipUri = record.senderSipUri,
            recipientUris = record.recipientUris,
            isGroup = record.isGroup,
            outerContentType = record.contentType,
            rawBody = record.rawBody,
            fallbackTimestampMs = record.sentAtEpochMs,
        )

    /**
     * Two-phase drain of queued offline pager-mode (`<= 1,300 B`) and session-mode MSRP
     * (`> 1,300 B`, including MLS Welcomes/Commits) messages:
     * 1. Fetches pending records with `ack=false` via [fetchPendingMailbox].
     * 2. Emits decoded events into [incomingEvents] (and runs optional [onMailboxBatchPersisted]).
     * 3. Acknowledges ONLY successfully emitted/persisted IDs via [ackPendingMailbox].
     */
    override suspend fun drainPendingMailbox(config: RcsProvisioningConfig): Int {
        val records = fetchPendingMailbox(config)
        if (records.isEmpty()) return 0

        val emittedIds = mutableListOf<String>()
        for (record in records) {
            val accepted = dispatchInboundPayload(
                fallbackMessageId = record.messageId,
                contributionId = record.contributionId,
                senderSipUri = record.senderSipUri,
                recipientUris = record.recipientUris,
                isGroup = record.isGroup,
                outerContentType = record.contentType,
                rawBody = record.rawBody,
                fallbackTimestampMs = record.sentAtEpochMs,
            )
            if (accepted) {
                emittedIds.add(record.itemId)
            }
        }

        if (emittedIds.isNotEmpty()) {
            val shouldAck = onMailboxBatchPersisted?.invoke(emittedIds) ?: true
            if (shouldAck) {
                ackPendingMailbox(config, emittedIds)
            }
        }
        return emittedIds.size
    }

    private suspend fun sendPagerModeSip(
        cfg: RcsProvisioningConfig,
        frame: OutboundRcsFrame,
    ): SendOutcome {
        if (!sipClient.isConnected) {
            val reconnect = connect(cfg)
            if (reconnect.isFailure) {
                return SendOutcome.RetryableError(null, reconnect.exceptionOrNull()?.message ?: "Reconnect failed")
            }
        }
        val callId = SipCodec.newCallId(cfg.homeDomain)
        val fromTag = SipCodec.newTag()
        return try {
            val resp = sipClient.sendRequestWithAuth(
                initialCSeq = cseqCounter.getAndAdd(2),
                username = cfg.impiAuthUser,
                password = cfg.sipAuthPassword,
            ) { cseq, authHeader ->
                SipCodec.buildMessageRequest(
                    destinationUri = frame.destinationUri,
                    fromSipUri = cfg.impuSipUri,
                    localContactHost = sipClient.localHostAddress,
                    localContactPort = sipClient.localPort,
                    callId = callId,
                    cseq = cseq,
                    contributionId = frame.contributionId,
                    contentType = frame.contentType,
                    body = frame.cpimBytes,
                    fromTag = fromTag,
                    authorizationHeader = authHeader,
                )
            }
            mapSipStatusToSendOutcome(resp.statusCode, resp.reasonPhrase)
        } catch (e: IOException) {
            SendOutcome.RetryableError(null, e.message ?: "SIP/TLS I/O failure")
        } catch (t: Throwable) {
            SendOutcome.RetryableError(null, t.message ?: "SIP send failed")
        }
    }

    private suspend fun sendSessionModeMsrp(
        cfg: RcsProvisioningConfig,
        frame: OutboundRcsFrame,
        callerExtraHeaders: Map<String, String> = emptyMap(),
    ): SendOutcome {
        val msrpHost = cfg.msrpRelayHost ?: cfg.sipProxyHost
        val msrpPort = cfg.msrpRelayPort ?: DEFAULT_MSRP_PORT
        val sessionResult = msrpSession.connect(msrpHost, msrpPort, sniHost = msrpHost)
        if (sessionResult.isFailure) {
            return SendOutcome.RetryableError(
                null,
                "MSRP/TLS connect failed: ${sessionResult.exceptionOrNull()?.message}",
            )
        }

        val extraHeaders = buildMsrpOutboundHeaders(cfg, frame, callerExtraHeaders)
        val groupToken = if (isGroupDestinationUri(frame.destinationUri)) {
            frame.destinationUri.substringAfter(':').substringBefore('@').substringBefore(';')
        } else {
            ""
        }
        val sessionToken = frame.contributionId.ifBlank { groupToken.ifBlank { UUID.randomUUID().toString() } }
        val toPath = "msrps://$msrpHost:$msrpPort/$sessionToken;tcp"
        val fromPath = "msrps://${cfg.homeDomain}:$msrpPort/${cfg.msisdnE164.removePrefix("+")};tcp"

        return try {
            val sendResult = msrpSession.sendMessage(
                toPath = toPath,
                fromPath = fromPath,
                messageId = frame.messageId,
                contentType = frame.contentType,
                payload = frame.cpimBytes,
                chunkSize = MsrpCodec.DEFAULT_CHUNK_SIZE,
                extraHeaders = extraHeaders,
                closeAfterSend = true,
            )
            if (sendResult.isSuccess) {
                SendOutcome.Accepted(sipStatusCode = 200, serverTimestampMs = clockMs())
            } else {
                SendOutcome.RetryableError(
                    null,
                    "MSRP/TLS send failed: ${sendResult.exceptionOrNull()?.message}",
                )
            }
        } finally {
            // Immediately close ephemeral outbound MSRP socket after 200 OK so Focus never
            // attempts live-relaying inbound traffic into an unread client socket.
            runCatching { msrpSession.close() }
        }
    }

    private fun startInboundCollector(cfg: RcsProvisioningConfig) {
        inboundCollectorJob?.cancel()
        inboundCollectorJob = scope.launch(Dispatchers.IO) {
            sipClient.incomingRequests.collect { request ->
                handleIncomingSipRequest(cfg, request)
            }
        }
    }

    private suspend fun handleIncomingSipRequest(
        cfg: RcsProvisioningConfig,
        request: SipRequest,
    ) {
        when (request.method.uppercase()) {
            "MESSAGE" -> {
                val contributionId = request.header("Contribution-ID")
                    ?: request.header("Conversation-ID")
                    ?: request.callId
                    ?: UUID.randomUUID().toString()
                val sender = extractSipUri(request.header("From")) ?: "sip:unknown@${cfg.homeDomain}"
                val recipient = extractSipUri(request.header("To")) ?: cfg.impuSipUri
                val isGroup = request.header("Conversation-ID") != null &&
                    recipient.contains("group", ignoreCase = true)

                val accepted = dispatchInboundPayload(
                    fallbackMessageId = request.callId ?: UUID.randomUUID().toString(),
                    contributionId = contributionId,
                    senderSipUri = sender,
                    recipientUris = listOf(recipient),
                    isGroup = isGroup,
                    outerContentType = request.contentType ?: CpimImdnCodec.CONTENT_TYPE_CPIM,
                    rawBody = request.body,
                    fallbackTimestampMs = clockMs(),
                )
                val status = if (accepted) 200 to "OK" else 400 to "Bad Request"
                runCatching {
                    sipClient.sendResponse(SipCodec.buildResponseFor(request, status.first, status.second))
                }
            }
            "OPTIONS", "NOTIFY", "BYE" -> {
                runCatching {
                    sipClient.sendResponse(SipCodec.buildResponseFor(request, 200, "OK"))
                }
            }
            else -> {
                runCatching {
                    sipClient.sendResponse(SipCodec.buildResponseFor(request, 405, "Method Not Allowed"))
                }
            }
        }
    }

    internal suspend fun dispatchInboundPayload(
        fallbackMessageId: String,
        contributionId: String,
        senderSipUri: String,
        recipientUris: List<String>,
        isGroup: Boolean,
        outerContentType: String,
        rawBody: ByteArray,
        fallbackTimestampMs: Long,
    ): Boolean {
        val event = decodeInboundPayload(
            fallbackMessageId = fallbackMessageId,
            contributionId = contributionId,
            senderSipUri = senderSipUri,
            recipientUris = recipientUris,
            isGroup = isGroup,
            outerContentType = outerContentType,
            rawBody = rawBody,
            fallbackTimestampMs = fallbackTimestampMs,
        ) ?: return false
        _incomingEvents.emit(event)
        return true
    }

    internal fun decodeInboundPayload(
        fallbackMessageId: String,
        contributionId: String,
        senderSipUri: String,
        recipientUris: List<String>,
        isGroup: Boolean,
        outerContentType: String,
        rawBody: ByteArray,
        fallbackTimestampMs: Long,
    ): IncomingTransportEvent? {
        val normalizedOuter = outerContentType.substringBefore(';').trim().lowercase()
        if (normalizedOuter == CpimImdnCodec.CONTENT_TYPE_CPIM) {
            val cpim = CpimImdnCodec.decodeCpim(rawBody) ?: return null
            val innerType = cpim.innerContentType.substringBefore(';').trim().lowercase()
            val effectiveSender = cpim.from.ifBlank { senderSipUri }
            val effectiveRecipients = cpim.to.ifEmpty { recipientUris }
            val effectiveTime = CpimImdnCodec.parseIsoUtcToEpochMs(cpim.dateTimeIso, fallbackTimestampMs)

            return when (innerType) {
                CpimImdnCodec.CONTENT_TYPE_IMDN_XML -> {
                    val imdn = CpimImdnCodec.decodeImdnXml(cpim.body) ?: return null
                    IncomingTransportEvent.DeliveryReportReceived(
                        targetMessageId = imdn.messageId,
                        fromSipUri = effectiveSender,
                        type = imdn.type,
                        timestampEpochMs = CpimImdnCodec.parseIsoUtcToEpochMs(imdn.dateTimeIso, effectiveTime),
                    )
                }
                CpimImdnCodec.CONTENT_TYPE_ISCOMPOSING_XML -> {
                    val composing = CpimImdnCodec.decodeIsComposingXml(cpim.body) ?: return null
                    IncomingTransportEvent.TypingIndicatorReceived(
                        contributionId = contributionId,
                        fromSipUri = effectiveSender,
                        isComposing = composing.isComposing,
                        refreshSeconds = composing.refreshSeconds,
                    )
                }
                else -> {
                    val msgId = cpim.messageId.ifBlank { fallbackMessageId }
                    IncomingTransportEvent.MessageReceived(
                        messageId = msgId,
                        contributionId = contributionId,
                        senderSipUri = effectiveSender,
                        recipientUris = effectiveRecipients,
                        isGroup = isGroup || effectiveRecipients.size > 1,
                        contentType = cpim.innerContentType,
                        payload = cpim.body,
                        sentAtEpochMs = effectiveTime,
                        requestedImdn = cpim.requestedImdn,
                    )
                }
            }
        }

        // Direct non-CPIM inner payloads (e.g., direct IMDN / typing / MLS from mailbox drain)
        return when (normalizedOuter) {
            CpimImdnCodec.CONTENT_TYPE_IMDN_XML -> {
                val imdn = CpimImdnCodec.decodeImdnXml(rawBody) ?: return null
                IncomingTransportEvent.DeliveryReportReceived(
                    targetMessageId = imdn.messageId,
                    fromSipUri = senderSipUri,
                    type = imdn.type,
                    timestampEpochMs = CpimImdnCodec.parseIsoUtcToEpochMs(imdn.dateTimeIso, fallbackTimestampMs),
                )
            }
            CpimImdnCodec.CONTENT_TYPE_ISCOMPOSING_XML -> {
                val composing = CpimImdnCodec.decodeIsComposingXml(rawBody) ?: return null
                IncomingTransportEvent.TypingIndicatorReceived(
                    contributionId = contributionId,
                    fromSipUri = senderSipUri,
                    isComposing = composing.isComposing,
                    refreshSeconds = composing.refreshSeconds,
                )
            }
            else -> {
                IncomingTransportEvent.MessageReceived(
                    messageId = fallbackMessageId,
                    contributionId = contributionId,
                    senderSipUri = senderSipUri,
                    recipientUris = recipientUris,
                    isGroup = isGroup || recipientUris.size > 1,
                    contentType = outerContentType,
                    payload = rawBody,
                    sentAtEpochMs = fallbackTimestampMs,
                    requestedImdn = emptySet(),
                )
            }
        }
    }

    private fun mapSipStatusToSendOutcome(code: Int, reason: String): SendOutcome =
        when (code) {
            in 200..299 -> SendOutcome.Accepted(code, clockMs())
            408, 429, 480, 500, 502, 503, 504 -> SendOutcome.RetryableError(code, "SIP $code $reason".trim())
            else -> SendOutcome.PermanentError(code, "SIP $code $reason".trim())
        }

    private fun extractSipUri(header: String?): String? {
        if (header.isNullOrBlank()) return null
        val lt = header.indexOf('<')
        val gt = header.indexOf('>')
        val raw = if (lt >= 0 && gt > lt) header.substring(lt + 1, gt) else header.substringBefore(';')
        return raw.trim().takeIf { it.isNotEmpty() }
    }

    private fun readBoundedBytes(stream: InputStream, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8_192)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n <= 0) break
            total += n
            if (total > maxBytes) return null
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}
