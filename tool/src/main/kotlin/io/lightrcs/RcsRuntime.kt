package io.lightrcs

import android.annotation.SuppressLint
import androidx.annotation.Keep
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import com.thelightphone.sdk.LightWork
import com.thelightphone.sdk.SealedLightContext
import com.thelightphone.sdk.shared.LightServerData
import com.thelightphone.sdk.shared.LightServerPushCredentials
import io.lightrcs.data.AndroidKeyStoreCipher
import io.lightrcs.data.AttachmentEntity
import io.lightrcs.data.AttachmentTransferState
import io.lightrcs.data.ConfigImporter
import io.lightrcs.data.DeliveryState
import io.lightrcs.data.KeyMaterialStore
import io.lightrcs.data.LabToolConfig
import io.lightrcs.data.MessageDirection
import io.lightrcs.data.MessageEntity
import io.lightrcs.data.MlsGroupEntity
import io.lightrcs.data.MlsKeyPackageEntity
import io.lightrcs.data.OutboxQueueEntity
import io.lightrcs.data.ParticipantEntity
import io.lightrcs.data.ParticipantRole
import io.lightrcs.data.RcsDatabase
import io.lightrcs.data.StoredLabToolConfigBundle
import io.lightrcs.data.ThreadEntity
import io.lightrcs.data.ThreadSummaryView
import io.lightrcs.data.WrappedProvisioningBundle
import io.lightrcs.mls.BouncyCastleMlsEngine
import io.lightrcs.mls.KdsClient
import io.lightrcs.mls.KdsEpochConflictException
import io.lightrcs.mls.MlsEngineTier
import io.lightrcs.mls.MlsProcessOutcome
import io.lightrcs.provisioning.DefaultLightOsProvisioningIpc
import io.lightrcs.provisioning.LabProvisioningOverrides
import io.lightrcs.provisioning.LightOsTs43Provisioner
import io.lightrcs.provisioning.OpenAcsProvisioner
import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.provisioning.ProvisioningResult
import io.lightrcs.provisioning.RcsProvisioningConfig
import io.lightrcs.push.PushHandleResult
import io.lightrcs.push.PushSyncCoordinator
import io.lightrcs.push.PushTokenRegistrar
import io.lightrcs.transport.CpimImdnCodec
import io.lightrcs.transport.CpimMessage
import io.lightrcs.transport.DirectSipMsrpTransport
import io.lightrcs.transport.HttpFileTransferClient
import io.lightrcs.transport.ImdnType
import io.lightrcs.transport.IncomingTransportEvent
import io.lightrcs.transport.LightOsImsBridgeTransport
import io.lightrcs.transport.MlsRcsFileInfo
import io.lightrcs.transport.OutboundRcsFrame
import io.lightrcs.transport.RcsTransport
import io.lightrcs.transport.SendOutcome
import io.lightrcs.transport.TlsConfig
import io.lightrcs.transport.TlsSocketFactory
import io.lightrcs.transport.TransportState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.io.File
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration.Companion.minutes

@Keep
data class RecipientInput(
    val displayName: String,
    val phoneE164: String,
    val contactId: Long? = null,
)

/**
 * Singleton runtime coordinator for LightRCS.
 *
 * Lifecycle & Leak Invariant (Spec §2.5):
 * - NEVER caches `SimpleLightScreen.lightContext` (which wraps `LightActivity`).
 * - ONLY caches the application-backed [SealedLightContext] supplied by `@LightJob("rcs-bootstrap")`
 *   (and other `@LightJob` workers via `LightWork.kt:243`), enabling warm-process push wakeups
 *   and aggregated `LightNotifications.post(...)` without ever retaining an Activity reference.
 * - Opens Room via [RcsDatabase.open] (`LightDb.kt:10` unwraps `applicationContext`).
 */
object RcsRuntime {

    private val KEY_PROVISIONING_MODE = stringPreferencesKey("rcs_provisioning_mode")
    private val KEY_WRAPPED_PROVISIONING_JSON = stringPreferencesKey("rcs_wrapped_provisioning_v1")
    private val KEY_WRAPPED_LAB_CONFIG_JSON = stringPreferencesKey("rcs_wrapped_lab_config_v1")
    private val KEY_PUSH_HMAC_WRAPPED_B64 = stringPreferencesKey("rcs_push_hmac_wrapped_v1")
    private val KEY_PUSH_HMAC_KEY_ID = stringPreferencesKey("rcs_push_hmac_key_id_v1")
    private val KEY_PUSH_REGISTERED_ENDPOINT = stringPreferencesKey("rcs_push_reg_endpoint_v1")
    private val KEY_PUSH_REGISTERED_AT_MS = longPreferencesKey("rcs_push_reg_at_ms_v1")
    private val KEY_MLS_IDENTITY_WRAPPED_B64 = stringPreferencesKey("rcs_mls_identity_wrapped_v1")
    private val KEY_MLS_IDENTITY_URI = stringPreferencesKey("rcs_mls_identity_uri_v1")
    private val KEY_MLS_ACTIVE_KP_REFS = stringPreferencesKey("rcs_mls_active_kp_refs_v1")

    private const val MIN_ACTIVE_KEY_PACKAGES: Int = 4
    private const val KEY_PACKAGE_BATCH_SIZE: Int = 8
    private const val MAX_OUTBOX_ATTEMPTS: Int = 5
    private val OUTBOX_BACKOFF_MS: LongArray = longArrayOf(
        15_000L,
        30_000L,
        60_000L,
        120_000L,
        300_000L,
    )

    private val json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val storageInitialized = AtomicBoolean(false)
    private val periodicScheduled = AtomicBoolean(false)
    private val toolManagerImportPending = AtomicBoolean(false)

    private val appContextRef = AtomicReference<SealedLightContext?>(null)
    private val databaseRef = AtomicReference<RcsDatabase?>(null)
    private val dataStoreRef = AtomicReference<DataStore<Preferences>?>(null)
    private val filesDirRef = AtomicReference<File?>(null)

    private val keyMaterialStore: KeyMaterialStore by lazy {
        KeyMaterialStore(AndroidKeyStoreCipher())
    }
    private val mlsEngine: BouncyCastleMlsEngine = BouncyCastleMlsEngine()

    private val transportMutex = Mutex()
    private val provisionMutex = Mutex()
    private val syncMutex = Mutex()
    private val outboxMutex = Mutex()
    private val mlsPersistMutex = Mutex()

    @Volatile private var activeTransport: RcsTransport? = null
    @Volatile private var activeConfigInMemory: RcsProvisioningConfig? = null
    @Volatile private var activeLabConfigInMemory: LabToolConfig? = null
    @Volatile private var transportStateJob: Job? = null
    @Volatile private var transportEventsJob: Job? = null
    @Volatile private var serverDataCollectorJob: Job? = null
    @Volatile private var threadsCollectorJob: Job? = null
    @Volatile private var activeOpenThreadId: String? = null

    private val typingExpiryJobs = ConcurrentHashMap<String, Job>()

    private val _threads = MutableStateFlow<List<ThreadSummaryView>>(emptyList())
    val threads: StateFlow<List<ThreadSummaryView>> = _threads.asStateFlow()

    private val _provisioningMode = MutableStateFlow(ProvisioningMode.DOCKER_LAB)
    val provisioningMode: StateFlow<ProvisioningMode> = _provisioningMode.asStateFlow()

    private val _transportState = MutableStateFlow(TransportState.OFFLINE)
    val transportState: StateFlow<TransportState> = _transportState.asStateFlow()

    private val _provisioningConfig = MutableStateFlow<RcsProvisioningConfig?>(null)
    val provisioningConfig: StateFlow<RcsProvisioningConfig?> = _provisioningConfig.asStateFlow()

    private val _labConfig = MutableStateFlow<LabToolConfig?>(null)
    val labConfig: StateFlow<LabToolConfig?> = _labConfig.asStateFlow()

    private val _pushCredentials = MutableStateFlow<LightServerPushCredentials?>(null)
    val pushCredentials: StateFlow<LightServerPushCredentials?> = _pushCredentials.asStateFlow()

    private val _pushRegisteredAtMs = MutableStateFlow<Long?>(null)
    val pushRegisteredAtMs: StateFlow<Long?> = _pushRegisteredAtMs.asStateFlow()

    private val _isBootstrapWarm = MutableStateFlow(false)
    val isBootstrapWarm: StateFlow<Boolean> = _isBootstrapWarm.asStateFlow()

    private val _isSyncing = MutableStateFlow(false)
    val isSyncing: StateFlow<Boolean> = _isSyncing.asStateFlow()

    private val _lastSyncAtMs = MutableStateFlow<Long?>(null)
    val lastSyncAtMs: StateFlow<Long?> = _lastSyncAtMs.asStateFlow()

    private val _lastStatusMessage = MutableStateFlow<String?>(null)
    val lastStatusMessage: StateFlow<String?> = _lastStatusMessage.asStateFlow()

    private val _typingByThread = MutableStateFlow<Map<String, String>>(emptyMap())
    val typingByThread: StateFlow<Map<String, String>> = _typingByThread.asStateFlow()

    val mlsTier: MlsEngineTier
        get() = mlsEngine.tier

    private val pushSyncCoordinator: PushSyncCoordinator = PushSyncCoordinator(
        secretProvider = { loadUnwrappedPushHmacSecret() },
        configProvider = { loadActiveProvisioningConfig() },
        mailboxDrainer = { cfg -> drainMailboxInternal(cfg) },
    )

    // -------------------------------------------------------------------------
    // EntryPoint & Lifecycle Hooks
    // -------------------------------------------------------------------------

    internal fun onToolCreate(serverData: StateFlow<LightServerData?>) {
        serverDataCollectorJob?.cancel()
        serverDataCollectorJob = scope.launch {
            serverData.collect { data ->
                val creds = data?.pushCredentials
                _pushCredentials.value = creds
                if (creds != null && activeConfigInMemory != null && _isBootstrapWarm.value) {
                    registerPushCredentialsIfReady(creds)
                }
            }
        }
    }

    internal fun onToolManagerDataUpdated() {
        val appCtx = appContextRef.get()
        if (appCtx == null) {
            toolManagerImportPending.set(true)
            return
        }
        scope.launch {
            importLabConfigFromContext(appCtx)
        }
    }

    internal suspend fun onIncomingPush(data: ByteArray): PushHandleResult {
        val result = pushSyncCoordinator.handlePushPayload(data)
        when (result) {
            is PushHandleResult.Drained -> {
                if (result.tickle.hasMlsWelcomePending) {
                    activeConfigInMemory?.let { drainPendingWelcomes(it) }
                }
                if (result.tickle.hasConfigRefresh) {
                    provisionAndConnect()
                }
                _lastSyncAtMs.value = System.currentTimeMillis()
                if (result.messageCount > 0) {
                    postAggregatedUnreadNotification()
                }
            }
            is PushHandleResult.DeferredNotBootstrapped -> {
                _lastStatusMessage.value = "Push deferred (cold start); periodic sync will drain"
            }
            is PushHandleResult.Rejected -> {
                // Intentionally ignore spoofed/replayed/malformed tickles without leaking secrets.
            }
        }
        return result
    }

    /**
     * Called from UI screens (`ThreadListScreen`) with `SimpleLightScreen.lightContext`.
     * Opens Room DB safely (unwraps `applicationContext`) and schedules `@LightJob` workers,
     * while NEVER storing [screenLightContext] in any singleton field.
     */
    fun attachFromScreen(screenLightContext: SealedLightContext) {
        ensureStorageInitialized(screenLightContext)
        LightWork.enqueue(screenLightContext, RCS_JOB_BOOTSTRAP)
        if (periodicScheduled.compareAndSet(false, true)) {
            LightWork.enqueuePeriodic(screenLightContext, RCS_JOB_PERIODIC_SYNC, 15.minutes)
        }
        onAppResume()
    }

    /**
     * Called exclusively from `@LightJob` handlers whose [appLightContext] wraps
     * `applicationContext` (`LightWork.kt:243`). Safe to retain for warm-process push wakeups.
     */
    fun attachApplicationContext(appLightContext: SealedLightContext) {
        appContextRef.set(appLightContext)
        _isBootstrapWarm.value = true
        ensureStorageInitialized(appLightContext)
    }

    internal suspend fun runBootstrapTasks() {
        restorePersistedState()
        val appCtx = appContextRef.get()
        if (appCtx != null && (toolManagerImportPending.compareAndSet(true, false) || activeLabConfigInMemory == null)) {
            importLabConfigFromContext(appCtx)
        }
        val cfg = activeConfigInMemory
        if (cfg != null) {
            ensureMlsInitialized(cfg)
            connectTransportIfNeeded(cfg)
            _pushCredentials.value?.let { registerPushCredentialsIfReady(it) }
        }
        val db = databaseRef.get()
        if (db != null && db.outboxDao().countPending() > 0) {
            appCtx?.let { LightWork.enqueue(it, RCS_JOB_OUTBOX_RETRY) }
        }
    }

    fun onAppPause() {
        (activeTransport as? DirectSipMsrpTransport)?.onAppPause()
    }

    fun onAppResume() {
        (activeTransport as? DirectSipMsrpTransport)?.onAppResume()
        scope.launch {
            restorePersistedState()
            val cfg = activeConfigInMemory
            if (cfg != null && _transportState.value == TransportState.OFFLINE) {
                connectTransportIfNeeded(cfg)
            }
        }
    }

    fun setActiveOpenThread(threadId: String?) {
        activeOpenThreadId = threadId
    }

    // -------------------------------------------------------------------------
    // Reactive Room Observers & Media Path Resolution
    // -------------------------------------------------------------------------

    fun observeMessages(threadId: String): Flow<List<MessageEntity>> =
        databaseRef.get()?.messageDao()?.observeByThread(threadId) ?: emptyFlow()

    fun observeAttachments(threadId: String): Flow<List<AttachmentEntity>> =
        databaseRef.get()?.attachmentDao()?.observeByThread(threadId) ?: emptyFlow()

    fun observeParticipants(threadId: String): Flow<List<ParticipantEntity>> =
        databaseRef.get()?.participantDao()?.observeByThread(threadId) ?: emptyFlow()

    fun observeThreadSummary(threadId: String): Flow<ThreadSummaryView?> =
        databaseRef.get()?.threadDao()?.observeSummary(threadId) ?: emptyFlow()

    fun getMediaDirectory(): File? {
        val base = filesDirRef.get() ?: return null
        return File(base, "media").apply { mkdirs() }
    }

    fun getDraftsDirectory(): File? {
        val base = filesDirRef.get() ?: return null
        return File(base, "drafts").apply { mkdirs() }
    }

    /**
     * Resolves a relative path stored in [AttachmentEntity.localRelPath] strictly beneath
     * `filesDir`, blocking path traversal attacks.
     */
    fun resolveMediaFile(localRelPath: String): File? {
        val base = filesDirRef.get()?.canonicalFile ?: return null
        val target = runCatching { File(base, localRelPath).canonicalFile }.getOrNull() ?: return null
        if (!target.path.startsWith(base.path + File.separator)) return null
        return target.takeIf { it.isFile }
    }

    // -------------------------------------------------------------------------
    // Provisioning, Mode Switching & Tool Manager Config Import
    // -------------------------------------------------------------------------

    suspend fun importLabConfigFromContext(lightContext: SealedLightContext): Result<LabToolConfig?> =
        withContext(Dispatchers.IO) {
            ensureStorageInitialized(lightContext)
            val candidates = listOf(
                "config/${ConfigImporter.DEFAULT_CONFIG_FILE}",
                ConfigImporter.DEFAULT_CONFIG_FILE,
                "config/lightrcs-lab-config.json",
                "lightrcs-lab-config.json",
            )
            var found: LabToolConfig? = null
            var lastError: Throwable? = null
            for (relPath in candidates) {
                val res = ConfigImporter.loadFromFileShare(lightContext, relPath)
                if (res.isSuccess) {
                    val cfg = res.getOrNull()
                    if (cfg != null) {
                        found = cfg
                        break
                    }
                } else {
                    lastError = res.exceptionOrNull()
                }
            }
            if (found == null) {
                if (lastError != null) {
                    val msg = "Config import error: ${lastError.message}"
                    _lastStatusMessage.value = msg
                    return@withContext Result.failure(lastError)
                }
                _lastStatusMessage.value = "No lightrcs_config.json found in Tool Manager"
                return@withContext Result.success(null)
            }

            activeLabConfigInMemory = found
            _labConfig.value = found.sanitizedForStorage()
            _provisioningMode.value = found.provisioningMode
            persistLabConfig(found)
            persistProvisioningMode(found.provisioningMode)
            _lastStatusMessage.value = "Imported config for ${found.msisdnE164}"

            provisionAndConnect()
            Result.success(found.sanitizedForStorage())
        }

    suspend fun provisionAndConnect(otpCode: String? = null): Result<RcsProvisioningConfig> =
        provisionMutex.withLock {
            withContext(Dispatchers.IO) {
                restorePersistedState()
                val mode = _provisioningMode.value
                val provider = when (mode) {
                    ProvisioningMode.DOCKER_LAB -> {
                        val lab = activeLabConfigInMemory
                            ?: return@withContext Result.failure<RcsProvisioningConfig>(
                                IllegalStateException("Upload config/lightrcs_config.json via Tool Manager first"),
                            ).also {
                                _lastStatusMessage.value = "Import Lab Config to provision"
                            }
                        OpenAcsProvisioner(
                            acsBaseUrl = lab.acsUrl,
                            msisdnE164 = lab.msisdnE164,
                            labCaPem = lab.labCaPem,
                            acsAuthToken = lab.acsAuthToken,
                            overrides = LabProvisioningOverrides(
                                sipProxyHost = lab.sipProxyHostOverride,
                                sipProxyPort = lab.sipProxyPortOverride,
                                msrpRelayHost = lab.msrpRelayHostOverride,
                                msrpRelayPort = lab.msrpRelayPortOverride,
                                kdsBaseUri = lab.kdsBaseUriOverride,
                                mailboxDrainUrl = lab.mailboxDrainUrlOverride,
                                pushRegistrationUrl = lab.pushRegistrationUrlOverride,
                            ),
                        )
                    }
                    ProvisioningMode.LIGHTOS_CARRIER_IMS -> LightOsTs43Provisioner()
                }

                val currentVer = activeConfigInMemory?.version ?: 0
                when (val res = provider.fetchConfig(currentVersion = currentVer, otpCode = otpCode)) {
                    is ProvisioningResult.Provisioned -> {
                        val cfg = res.config
                        activeConfigInMemory = cfg
                        _provisioningConfig.value = cfg.sanitizedForStorage()
                        persistProvisioningConfig(cfg)
                        ensureMlsInitialized(cfg)
                        val conn = connectTransportIfNeeded(cfg)
                        _pushCredentials.value?.let { registerPushCredentialsIfReady(it) }
                        _lastStatusMessage.value = if (conn.isSuccess) {
                            "Registered as ${cfg.msisdnE164}"
                        } else {
                            "Provisioned; transport: ${conn.exceptionOrNull()?.message ?: "offline"}"
                        }
                        Result.success(cfg.sanitizedForStorage())
                    }
                    is ProvisioningResult.OtpRequired -> {
                        val msg = "ACS requires SMS OTP (retry in ${res.retryAfterSec}s)"
                        _lastStatusMessage.value = msg
                        Result.failure(IllegalStateException(msg))
                    }
                    is ProvisioningResult.DisabledByCarrier -> {
                        _lastStatusMessage.value = "Disabled: ${res.reason}"
                        Result.failure(IllegalStateException(res.reason))
                    }
                    is ProvisioningResult.TransientFailure -> {
                        _lastStatusMessage.value = res.message
                        Result.failure(IllegalStateException(res.message))
                    }
                }
            }
        }

    suspend fun switchProvisioningMode(mode: ProvisioningMode) {
        if (_provisioningMode.value == mode && activeTransport != null) return
        transportMutex.withLock {
            runCatching { activeTransport?.disconnect() }
            transportStateJob?.cancel()
            transportEventsJob?.cancel()
            activeTransport = null
        }
        _provisioningMode.value = mode
        persistProvisioningMode(mode)

        if (mode == ProvisioningMode.LIGHTOS_CARRIER_IMS) {
            val imsTransport = LightOsImsBridgeTransport(
                subscriptionId = 0,
                provisioningIpc = DefaultLightOsProvisioningIpc,
            )
            installTransport(imsTransport)
            _transportState.value = TransportState.UNSUPPORTED
            _lastStatusMessage.value = "Carrier IMS requires Deliverable B LightOS update"
        } else {
            _transportState.value = TransportState.OFFLINE
            _lastStatusMessage.value = "Switched to DOCKER_LAB mode"
            val cfg = activeConfigInMemory
            if (cfg != null) {
                connectTransportIfNeeded(cfg)
            }
        }
    }

    // -------------------------------------------------------------------------
    // Thread Creation, Messaging, Attachments & E2EE Management
    // -------------------------------------------------------------------------

    suspend fun createDirectOrGroupThread(
        recipients: List<RecipientInput>,
        groupTitle: String? = null,
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            require(recipients.isNotEmpty()) { "At least one recipient is required" }
            val db = databaseRef.get() ?: error("Database not initialized")
            val cfg = activeConfigInMemory
            val homeDomain = cfg?.homeDomain ?: "ims.lab.local"
            val isGroup = recipients.size > 1
            val normalizedRecipients = recipients.map { r ->
                val e164 = normalizeE164(r.phoneE164)
                val sipUri = "sip:$e164@$homeDomain"
                Triple(r, e164, sipUri)
            }

            // Reuse existing 1:1 thread if one already exists for this peer SIP URI.
            if (!isGroup) {
                val peerUri = normalizedRecipients.first().third
                val existing = findDirectThreadForPeer(db, peerUri)
                if (existing != null) {
                    return@runCatching existing.id
                }
            }

            val threadId = UUID.randomUUID().toString()
            val title = when {
                !groupTitle.isNullOrBlank() -> groupTitle.trim()
                isGroup -> normalizedRecipients.joinToString(", ") { it.first.displayName.ifBlank { it.second } }
                else -> normalizedRecipients.first().first.displayName.ifBlank { normalizedRecipients.first().second }
            }
            val nowMs = System.currentTimeMillis()
            val groupIdBytes = threadId.toByteArray(Charsets.UTF_8)

            db.threadDao().upsert(
                ThreadEntity(
                    id = threadId,
                    isGroup = isGroup,
                    title = title,
                    lastTimestampMs = nowMs,
                    mlsGroupId = groupIdBytes,
                    mlsTier = mlsEngine.tier.name,
                ),
            )

            val participantEntities = buildList {
                if (cfg != null) {
                    add(
                        ParticipantEntity(
                            threadId = threadId,
                            sipUri = cfg.impuSipUri,
                            displayName = "You",
                            phoneE164 = cfg.msisdnE164,
                            role = ParticipantRole.SELF,
                        ),
                    )
                }
                normalizedRecipients.forEach { (rec, e164, sipUri) ->
                    add(
                        ParticipantEntity(
                            threadId = threadId,
                            sipUri = sipUri,
                            displayName = rec.displayName.ifBlank { e164 },
                            phoneE164 = e164,
                            contactId = rec.contactId,
                            role = ParticipantRole.MEMBER,
                        ),
                    )
                }
            }
            db.participantDao().upsertAll(participantEntities)

            // Best-effort MLS group bootstrap if provisioned & KDS reachable; offline creation still succeeds.
            if (cfg != null && cfg.mlsEnabled) {
                runCatching {
                    bootstrapMlsGroupForThread(
                        cfg = cfg,
                        groupId = groupIdBytes,
                        peerSipUris = normalizedRecipients.map { it.third },
                    )
                }
            }

            threadId
        }
    }

    suspend fun sendTextMessage(threadId: String, bodyText: String): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val trimmed = bodyText.trim()
                require(trimmed.isNotEmpty()) { "Message body cannot be empty" }
                val db = databaseRef.get() ?: error("Database not initialized")
                val thread = db.threadDao().getById(threadId) ?: error("Thread not found")
                val cfg = activeConfigInMemory
                val nowMs = System.currentTimeMillis()
                val messageId = UUID.randomUUID().toString()
                val senderUri = cfg?.impuSipUri ?: "sip:local@ims.lab.local"

                val mlsGroupId = thread.mlsGroupId
                val currentEpoch = mlsGroupId?.let { mlsEngine.getGroupEpoch(it) }
                val encrypted = cfg != null && cfg.mlsEnabled && mlsGroupId != null

                val entity = MessageEntity(
                    id = messageId,
                    threadId = threadId,
                    senderSipUri = senderUri,
                    direction = MessageDirection.OUT,
                    bodyText = trimmed,
                    contentType = CpimImdnCodec.CONTENT_TYPE_TEXT_PLAIN,
                    sentAtMs = nowMs,
                    receivedAtMs = nowMs,
                    deliveryState = DeliveryState.QUEUED,
                    isEncrypted = encrypted,
                    mlsEpoch = currentEpoch,
                )
                db.messageDao().insertIdempotentAndTouchThread(
                    message = entity,
                    preview = trimmed.take(80),
                    unreadDelta = 0,
                )
                db.outboxDao().enqueue(
                    OutboxQueueEntity(
                        messageId = messageId,
                        threadId = threadId,
                        attemptCount = 0,
                        nextRetryAtMs = nowMs,
                    ),
                )

                val deliveredNow = attemptSendQueuedMessage(db, thread, entity)
                if (!deliveredNow) {
                    scheduleOutboxRetryWorker()
                }
                messageId
            }
        }

    suspend fun sendImageAttachment(
        threadId: String,
        preparedJpegFile: File,
        fileName: String,
    ): Result<String> = sendMediaAttachment(
        threadId = threadId,
        sourceFile = preparedJpegFile,
        fileName = fileName,
        mimeType = "image/jpeg",
        durationMs = null,
        previewLabel = "[Photo] $fileName",
    )

    suspend fun sendVoiceNote(
        threadId: String,
        m4aFile: File,
        durationMs: Long,
    ): Result<String> = sendMediaAttachment(
        threadId = threadId,
        sourceFile = m4aFile,
        fileName = m4aFile.name,
        mimeType = "audio/mp4",
        durationMs = durationMs,
        previewLabel = "[Voice ${formatDurationShort(durationMs)}]",
    )

    private suspend fun sendMediaAttachment(
        threadId: String,
        sourceFile: File,
        fileName: String,
        mimeType: String,
        durationMs: Long?,
        previewLabel: String,
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val db = databaseRef.get() ?: error("Database not initialized")
            val thread = db.threadDao().getById(threadId) ?: error("Thread not found")
            val baseDir = filesDirRef.get() ?: error("Storage not initialized")
            val mediaDir = File(baseDir, "media").apply { mkdirs() }
            val safeName = sanitizeFileName(fileName)
            val destFile = if (sourceFile.canonicalFile.parentFile == mediaDir.canonicalFile) {
                sourceFile
            } else {
                val target = File(mediaDir, "${UUID.randomUUID()}_$safeName")
                sourceFile.copyTo(target, overwrite = true)
                target
            }
            val relPath = "media/${destFile.name}"

            val cfg = activeConfigInMemory
            val nowMs = System.currentTimeMillis()
            val messageId = UUID.randomUUID().toString()
            val attachmentId = UUID.randomUUID().toString()
            val senderUri = cfg?.impuSipUri ?: "sip:local@ims.lab.local"
            val mlsGroupId = thread.mlsGroupId
            val currentEpoch = mlsGroupId?.let { mlsEngine.getGroupEpoch(it) }

            val msgEntity = MessageEntity(
                id = messageId,
                threadId = threadId,
                senderSipUri = senderUri,
                direction = MessageDirection.OUT,
                bodyText = previewLabel,
                contentType = CpimImdnCodec.CONTENT_TYPE_MLS_FILE_INFO,
                sentAtMs = nowMs,
                receivedAtMs = nowMs,
                deliveryState = DeliveryState.QUEUED,
                isEncrypted = cfg != null && cfg.mlsEnabled && mlsGroupId != null,
                mlsEpoch = currentEpoch,
            )
            db.messageDao().insertIdempotentAndTouchThread(
                message = msgEntity,
                preview = previewLabel,
                unreadDelta = 0,
            )

            val attachmentEntity = AttachmentEntity(
                id = attachmentId,
                messageId = messageId,
                mimeType = mimeType,
                fileName = safeName,
                sizeBytes = destFile.length(),
                durationMs = durationMs,
                localRelPath = relPath,
                transferState = AttachmentTransferState.UPLOADING,
            )
            db.attachmentDao().upsert(attachmentEntity)

            if (cfg == null) {
                db.attachmentDao().updateTransferState(attachmentId, AttachmentTransferState.FAILED)
                db.messageDao().updateDeliveryState(messageId, DeliveryState.FAILED)
                _lastStatusMessage.value = "Saved locally; provision to upload media"
                return@runCatching messageId
            }

            val ftClient = buildHttpFileTransferClient()
            val stagingDir = File(baseDir, "staging").apply { mkdirs() }
            val uploadRes = ftClient.uploadEncrypted(
                config = cfg,
                sourceFile = destFile,
                fileName = safeName,
                mimeType = mimeType,
                stagingDir = stagingDir,
                durationMs = durationMs,
            )
            val fileInfo = uploadRes.getOrElse { err ->
                db.attachmentDao().updateTransferState(attachmentId, AttachmentTransferState.FAILED)
                db.messageDao().updateDeliveryState(messageId, DeliveryState.FAILED)
                _lastStatusMessage.value = "Media upload failed: ${err.message}"
                return@runCatching messageId
            }

            val wrappedKey = wrapFileInfoKey(attachmentId, fileInfo)
            db.attachmentDao().upsert(
                attachmentEntity.copy(
                    remoteUrl = fileInfo.downloadUrl,
                    mediaKeyWrapped = wrappedKey,
                    sha256Hex = fileInfo.plaintextSha256Hex,
                    transferState = AttachmentTransferState.COMPLETED,
                ),
            )

            val descriptorBytes = HttpFileTransferClient.encodeMlsFileInfo(fileInfo)
            val outcome = sendInnerPayloadOverTransport(
                db = db,
                cfg = cfg,
                thread = thread,
                messageId = messageId,
                innerContentType = CpimImdnCodec.CONTENT_TYPE_MLS_FILE_INFO,
                innerPayload = descriptorBytes,
                sentAtMs = nowMs,
            )
            when (outcome) {
                is SendOutcome.Accepted -> {
                    db.messageDao().updateDeliveryState(messageId, DeliveryState.SENT)
                }
                is SendOutcome.RetryableError -> {
                    db.outboxDao().enqueue(
                        OutboxQueueEntity(
                            messageId = messageId,
                            threadId = threadId,
                            attemptCount = 1,
                            nextRetryAtMs = nowMs + OUTBOX_BACKOFF_MS[0],
                            lastError = outcome.reason,
                        ),
                    )
                    scheduleOutboxRetryWorker()
                }
                is SendOutcome.PermanentError -> {
                    db.messageDao().updateDeliveryState(messageId, DeliveryState.FAILED)
                }
            }
            messageId
        }
    }

    suspend fun downloadAttachment(attachmentId: String): Result<File> = withContext(Dispatchers.IO) {
        runCatching {
            val db = databaseRef.get() ?: error("Database not initialized")
            val attachment = db.attachmentDao().getById(attachmentId) ?: error("Attachment not found")
            attachment.localRelPath?.let { rel ->
                resolveMediaFile(rel)?.let { return@runCatching it }
            }
            val cfg = activeConfigInMemory ?: error("Not provisioned")
            val wrapped = attachment.mediaKeyWrapped ?: error("Missing wrapped media key")
            val infoBytes = keyMaterialStore.unwrapMediaKey(attachmentId, wrapped)
            val fileInfo = try {
                HttpFileTransferClient.decodeMlsFileInfo(infoBytes)
                    ?: error("Corrupted media descriptor")
            } finally {
                infoBytes.fill(0)
            }
            if (!HttpFileTransferClient.SAFE_FILE_ID_REGEX.matches(fileInfo.fileId)) {
                error("Rejected attachment with invalid remote fileId")
            }

            db.attachmentDao().updateTransferState(attachmentId, AttachmentTransferState.DOWNLOADING)
            val mediaDir = getMediaDirectory() ?: error("Media directory unavailable")
            val safeName = sanitizeFileName(attachment.fileName)
            val destFile = File(mediaDir, "${attachment.id}_$safeName")
            val result = buildHttpFileTransferClient().downloadAndDecrypt(
                config = cfg,
                fileInfo = fileInfo,
                destinationFile = destFile,
                allowedRootDir = mediaDir,
            )
            result.fold(
                onSuccess = { file ->
                    db.attachmentDao().updateTransferState(
                        attachmentId = attachmentId,
                        state = AttachmentTransferState.COMPLETED,
                        localRelPath = "media/${file.name}",
                    )
                    file
                },
                onFailure = { err ->
                    db.attachmentDao().updateTransferState(attachmentId, AttachmentTransferState.FAILED)
                    throw err
                },
            )
        }
    }

    suspend fun markThreadRead(threadId: String) = withContext(Dispatchers.IO) {
        val db = databaseRef.get() ?: return@withContext
        val unreadIncoming = db.messageDao().getUnreadIncoming(threadId)
        db.messageDao().markIncomingRead(threadId)
        db.threadDao().markRead(threadId)

        val transport = activeTransport
        if (transport != null && _transportState.value == TransportState.REGISTERED) {
            for (msg in unreadIncoming) {
                runCatching {
                    transport.sendImdn(msg.id, msg.senderSipUri, ImdnType.DISPLAYED)
                }
            }
        }
        postAggregatedUnreadNotification()
    }

    suspend fun sendTypingIndicator(threadId: String, isComposing: Boolean) = withContext(Dispatchers.IO) {
        val db = databaseRef.get() ?: return@withContext
        val transport = activeTransport ?: return@withContext
        if (_transportState.value != TransportState.REGISTERED) return@withContext
        val destination = resolveDestinationUri(db, threadId) ?: return@withContext
        runCatching {
            transport.sendTyping(threadId, destination, isComposing)
        }
    }

    suspend fun syncMailboxNow(triggeredByBackground: Boolean = false): Int = syncMutex.withLock {
        withContext(Dispatchers.IO) {
            if (!_isSyncing.compareAndSet(false, true)) return@withContext 0
            try {
                restorePersistedState()
                val cfg = activeConfigInMemory
                if (cfg == null) {
                    if (!triggeredByBackground) {
                        _lastStatusMessage.value = "Not provisioned; import config in Diagnostics"
                    }
                    return@withContext 0
                }
                ensureMlsInitialized(cfg)
                val welcomesJoined = drainPendingWelcomes(cfg)
                val drained = drainMailboxInternal(cfg)
                _lastSyncAtMs.value = System.currentTimeMillis()
                if (!triggeredByBackground) {
                    _lastStatusMessage.value = when {
                        drained > 0 || welcomesJoined > 0 -> "Synced $drained msg(s), $welcomesJoined group(s)"
                        else -> "Up to date"
                    }
                }
                drained
            } finally {
                _isSyncing.value = false
            }
        }
    }

    /**
     * Drains all due [OutboxQueueEntity] entries in strict FIFO order.
     * Returns `true` if retryable rows remain pending in the queue.
     */
    suspend fun drainOutboxDue(): Boolean = outboxMutex.withLock {
        withContext(Dispatchers.IO) {
            restorePersistedState()
            val db = databaseRef.get() ?: return@withContext false
            val nowMs = System.currentTimeMillis()
            val dueRows = db.outboxDao().getDue(nowMs)
            for (row in dueRows) {
                val msg = db.messageDao().getById(row.messageId)
                val thread = db.threadDao().getById(row.threadId)
                if (msg == null || thread == null) {
                    db.outboxDao().remove(row.messageId)
                    continue
                }
                val sent = attemptSendQueuedMessage(db, thread, msg, existingAttempt = row.attemptCount)
                if (sent) {
                    db.outboxDao().remove(row.messageId)
                }
            }
            db.outboxDao().countPending() > 0
        }
    }

    /**
     * Posts a single aggregated unread summary notification through the app-backed
     * [SealedLightContext.notifications] (`LightNotifications.kt:41` uses a single fixed
     * `IMMEDIATE_NOTIFICATION_ID`). Cancels the notification when total unread reaches 0.
     */
    @SuppressLint("MissingPermission")
    suspend fun postAggregatedUnreadNotification() = withContext(Dispatchers.IO) {
        val ctx = appContextRef.get() ?: return@withContext
        val db = databaseRef.get() ?: return@withContext
        val notifications = ctx.notifications
        val totalUnread = db.threadDao().getTotalUnreadCount()
        if (totalUnread <= 0) {
            runCatching { notifications.cancel() }
            return@withContext
        }
        if (!notifications.canPostNotifications()) return@withContext
        val unreadThreads = db.threadDao().getUnreadSummariesSnapshot().filter { !it.muted }
        if (unreadThreads.isEmpty()) {
            runCatching { notifications.cancel() }
            return@withContext
        }
        val title = "LightRCS — $totalUnread unread"
        val text = if (unreadThreads.size == 1) {
            val t = unreadThreads.first()
            "${t.title}: ${t.lastMessagePreview.ifBlank { "New RCS message" }}"
        } else {
            unreadThreads.take(3).joinToString(", ") { t ->
                if (t.unreadCount > 1) "${t.title} (${t.unreadCount})" else t.title
            }
        }
        runCatching { notifications.post(title, text) }
    }

    suspend fun getSafetyNumber(threadId: String? = null): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val db = databaseRef.get() ?: error("Database not initialized")
            val groupId = if (threadId != null) {
                db.threadDao().getById(threadId)?.mlsGroupId
            } else {
                db.mlsGroupDao().getAll().firstOrNull()?.groupId
            } ?: error("No active MLS group")

            if (mlsEngine.getGroupEpoch(groupId) == null) {
                restoreGroupIntoEngine(db, groupId)
            }
            mlsEngine.exportSafetyNumber(groupId)
        }
    }

    suspend fun getGroupIdForThread(threadId: String?): ByteArray? = withContext(Dispatchers.IO) {
        val db = databaseRef.get() ?: return@withContext null
        if (threadId != null) {
            db.threadDao().getById(threadId)?.mlsGroupId
        } else {
            db.mlsGroupDao().getAll().firstOrNull()?.groupId
        }
    }

    suspend fun resetGroupE2ee(groupId: ByteArray): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val db = databaseRef.get() ?: error("Database not initialized")
            mlsEngine.resetGroup(groupId)
            db.mlsGroupDao().deleteByGroupId(groupId)
            val thread = db.threadDao().getByMlsGroupId(groupId)
            val cfg = activeConfigInMemory
            if (thread != null && cfg != null && cfg.mlsEnabled) {
                val peers = db.participantDao().getByThread(thread.id)
                    .filter { it.role != ParticipantRole.SELF }
                    .map { it.sipUri }
                if (peers.isNotEmpty()) {
                    runCatching { bootstrapMlsGroupForThread(cfg, groupId, peers) }
                }
            }
            _lastStatusMessage.value = "MLS group session reset"
        }
    }

    // -------------------------------------------------------------------------
    // Internal Storage, Transport, MLS & Event Plumbing
    // -------------------------------------------------------------------------

    private fun ensureStorageInitialized(context: SealedLightContext) {
        if (!storageInitialized.compareAndSet(false, true)) return
        val db = RcsDatabase.open(context)
        databaseRef.set(db)
        dataStoreRef.set(context.dataStore)
        filesDirRef.set(context.filesDir)

        threadsCollectorJob?.cancel()
        threadsCollectorJob = scope.launch {
            db.threadDao().observeSummaries().collect { summaries ->
                _threads.value = summaries
            }
        }
    }

    private suspend fun restorePersistedState() {
        val ds = dataStoreRef.get() ?: return
        val prefs = runCatching { ds.data.first() }.getOrNull() ?: return

        prefs[KEY_PROVISIONING_MODE]?.let { rawMode ->
            runCatching { ProvisioningMode.valueOf(rawMode) }.getOrNull()?.let {
                _provisioningMode.value = it
            }
        }
        _pushRegisteredAtMs.value = prefs[KEY_PUSH_REGISTERED_AT_MS]

        if (activeLabConfigInMemory == null) {
            prefs[KEY_WRAPPED_LAB_CONFIG_JSON]?.let { rawBundle ->
                runCatching {
                    val bundle = json.decodeFromString(StoredLabToolConfigBundle.serializer(), rawBundle)
                    val unwrapped = ConfigImporter.unwrapFromStorage(bundle, keyMaterialStore)
                    activeLabConfigInMemory = unwrapped
                    _labConfig.value = unwrapped.sanitizedForStorage()
                }
            }
        }

        if (activeConfigInMemory == null) {
            prefs[KEY_WRAPPED_PROVISIONING_JSON]?.let { rawBundle ->
                runCatching {
                    val bundle = json.decodeFromString(WrappedProvisioningBundle.serializer(), rawBundle)
                    val unwrapped = keyMaterialStore.unwrapProvisioningCredentials(bundle)
                    activeConfigInMemory = unwrapped
                    _provisioningConfig.value = unwrapped.sanitizedForStorage()
                }
            }
        }
    }

    private suspend fun persistProvisioningMode(mode: ProvisioningMode) {
        val ds = dataStoreRef.get() ?: return
        runCatching {
            ds.edit { it[KEY_PROVISIONING_MODE] = mode.name }
        }
    }

    private suspend fun persistLabConfig(config: LabToolConfig) {
        val ds = dataStoreRef.get() ?: return
        runCatching {
            val bundle = ConfigImporter.wrapForStorage(config, keyMaterialStore)
            val serialized = json.encodeToString(StoredLabToolConfigBundle.serializer(), bundle)
            ds.edit { it[KEY_WRAPPED_LAB_CONFIG_JSON] = serialized }
        }
    }

    private suspend fun persistProvisioningConfig(config: RcsProvisioningConfig) {
        val ds = dataStoreRef.get() ?: return
        runCatching {
            val bundle = keyMaterialStore.wrapProvisioningCredentials(config)
            val serialized = json.encodeToString(WrappedProvisioningBundle.serializer(), bundle)
            ds.edit { it[KEY_WRAPPED_PROVISIONING_JSON] = serialized }
        }
    }

    private suspend fun loadActiveProvisioningConfig(): RcsProvisioningConfig? {
        activeConfigInMemory?.let { return it }
        restorePersistedState()
        return activeConfigInMemory
    }

    private suspend fun loadUnwrappedPushHmacSecret(): ByteArray? {
        val ds = dataStoreRef.get() ?: return null
        val prefs = runCatching { ds.data.first() }.getOrNull() ?: return null
        val b64 = prefs[KEY_PUSH_HMAC_WRAPPED_B64] ?: return null
        val keyId = prefs[KEY_PUSH_HMAC_KEY_ID] ?: return null
        return runCatching {
            val wrapped = Base64.getDecoder().decode(b64)
            keyMaterialStore.unwrapPushTickleSecret(keyId, wrapped)
        }.getOrNull()
    }

    private suspend fun registerPushCredentialsIfReady(creds: LightServerPushCredentials) {
        val cfg = activeConfigInMemory ?: return
        if (cfg.pushRegistrationUrl.isNullOrBlank()) return
        val ds = dataStoreRef.get() ?: return
        val prefs = runCatching { ds.data.first() }.getOrNull()
        val existingWrapped = prefs?.get(KEY_PUSH_HMAC_WRAPPED_B64)?.let {
            runCatching { Base64.getDecoder().decode(it) }.getOrNull()
        }
        val alreadyRegisteredEndpoint = prefs?.get(KEY_PUSH_REGISTERED_ENDPOINT)
        if (alreadyRegisteredEndpoint == creds.pushEndpoint && existingWrapped != null) {
            return
        }

        val registrar = PushTokenRegistrar(
            keyMaterialStore = keyMaterialStore,
            mode = _provisioningMode.value,
            labCaPem = activeLabCaPem(),
        )
        registrar.register(
            config = cfg,
            pushEndpoint = creds.pushEndpoint,
            existingWrappedSecret = existingWrapped,
        ).onSuccess { result ->
            val encodedWrapped = Base64.getEncoder().encodeToString(result.hmacSecretWrapped)
            runCatching {
                ds.edit { edit ->
                    edit[KEY_PUSH_HMAC_WRAPPED_B64] = encodedWrapped
                    edit[KEY_PUSH_HMAC_KEY_ID] = result.hmacSecretKeyId
                    edit[KEY_PUSH_REGISTERED_ENDPOINT] = result.pushEndpoint
                    edit[KEY_PUSH_REGISTERED_AT_MS] = result.registeredAtEpochMs
                }
            }
            _pushRegisteredAtMs.value = result.registeredAtEpochMs
        }
    }

    private suspend fun ensureMlsInitialized(cfg: RcsProvisioningConfig) = mlsPersistMutex.withLock {
        val ds = dataStoreRef.get()
        if (!mlsEngine.hasIdentityLoaded()) {
            val prefs = ds?.let { runCatching { it.data.first() }.getOrNull() }
            val storedUri = prefs?.get(KEY_MLS_IDENTITY_URI)
            val storedB64 = prefs?.get(KEY_MLS_IDENTITY_WRAPPED_B64)
            var restored = false
            if (storedUri == cfg.impuSipUri && !storedB64.isNullOrBlank()) {
                val raw = runCatching {
                    val wrapped = Base64.getDecoder().decode(storedB64)
                    keyMaterialStore.unwrapMlsIdentityKey(cfg.impuSipUri, wrapped)
                }.getOrNull()
                if (raw != null) {
                    try {
                        mlsEngine.importIdentityState(raw)
                        restored = true
                    } catch (_: Throwable) {
                        restored = false
                    } finally {
                        raw.fill(0)
                    }
                }
            }
            if (!restored) {
                mlsEngine.initIdentity(cfg.impuSipUri)
                val exported = mlsEngine.exportIdentityState()
                try {
                    val wrapped = keyMaterialStore.wrapMlsIdentityKey(cfg.impuSipUri, exported)
                    val b64 = Base64.getEncoder().encodeToString(wrapped)
                    ds?.edit { edit ->
                        edit[KEY_MLS_IDENTITY_URI] = cfg.impuSipUri
                        edit[KEY_MLS_IDENTITY_WRAPPED_B64] = b64
                    }
                } finally {
                    exported.fill(0)
                }
            }
        }

        // Restore persisted MLS groups and unconsumed KeyPackages into memory.
        val db = databaseRef.get()
        val kds = buildKdsClient(cfg)
        if (db != null) {
            for (row in db.mlsGroupDao().getAll()) {
                if (mlsEngine.getGroupEpoch(row.groupId) == null) {
                    restoreGroupIntoEngine(db, row.groupId)
                }
            }

            val nowMs = System.currentTimeMillis()
            db.mlsKeyPackageDao().pruneExpired(nowMs)

            // Restore all unconsumed KeyPackage private keys persisted in Room `mls_key_packages`.
            val unconsumedByRef = LinkedHashMap<String, MlsKeyPackageEntity>()
            for (pending in db.mlsKeyPackageDao().getPendingUpload(nowMs)) {
                unconsumedByRef[pending.refHashHex] = pending
            }
            val trackedRefs = loadTrackedKeyPackageRefs(ds)
            for (refHex in trackedRefs) {
                if (refHex !in unconsumedByRef) {
                    val row = db.mlsKeyPackageDao().getByRefHash(refHex)
                    if (row != null && row.expiresAtMs > nowMs) {
                        unconsumedByRef[refHex] = row
                    }
                }
            }

            val survivingRefs = mutableListOf<String>()
            val pendingUploadRows = mutableListOf<MlsKeyPackageEntity>()
            for (row in unconsumedByRef.values) {
                val unwrappedBlob = runCatching {
                    keyMaterialStore.unwrapMlsInitPrivateKey(row.refHashHex, row.initPrivKeyWrapped)
                }.getOrNull() ?: continue
                val restoredOk = try {
                    runCatching {
                        mlsEngine.restoreKeyPackageFromBlob(row.publicPackageBytes, unwrappedBlob)
                    }.isSuccess
                } finally {
                    unwrappedBlob.fill(0)
                }
                if (restoredOk) {
                    survivingRefs.add(row.refHashHex)
                    if (!row.uploadedToKds) {
                        pendingUploadRows.add(row)
                    }
                }
            }

            // Re-upload any restored rows that had not yet been acknowledged by KDS.
            if (kds != null && pendingUploadRows.isNotEmpty()) {
                runCatching {
                    kds.uploadKeyPackages(
                        cfg.impuSipUri,
                        pendingUploadRows.map { it.publicPackageBytes },
                        mlsEngine.cipherSuiteId,
                    )
                    db.mlsKeyPackageDao().markUploaded(pendingUploadRows.map { it.refHashHex })
                }
            }

            // Generate and persist a fresh batch ONLY when active uploaded KeyPackages drop below 4.
            val activeUploadedCount = db.mlsKeyPackageDao().countActiveUploaded(nowMs)
            if (kds != null && activeUploadedCount < MIN_ACTIVE_KEY_PACKAGES) {
                runCatching {
                    val records = mlsEngine.generateKeyPackagesWithSecrets(KEY_PACKAGE_BATCH_SIZE)
                    try {
                        val entities = records.map { rec ->
                            MlsKeyPackageEntity(
                                refHashHex = rec.refHashHex,
                                publicPackageBytes = rec.publicPackageBytes,
                                initPrivKeyWrapped = keyMaterialStore.wrapMlsInitPrivateKey(
                                    rec.refHashHex,
                                    rec.privateMaterialBlob,
                                ),
                                uploadedToKds = false,
                                expiresAtMs = rec.expiresAtMs,
                            )
                        }
                        db.mlsKeyPackageDao().upsertAll(entities)
                        val newRefs = records.map { it.refHashHex }
                        survivingRefs.addAll(newRefs)
                        saveTrackedKeyPackageRefs(ds, survivingRefs.distinct())

                        kds.uploadKeyPackages(
                            cfg.impuSipUri,
                            records.map { it.publicPackageBytes },
                            mlsEngine.cipherSuiteId,
                        )
                        db.mlsKeyPackageDao().markUploaded(newRefs)
                    } finally {
                        records.forEach { it.zeroizePrivateMaterial() }
                    }
                }
            } else {
                saveTrackedKeyPackageRefs(ds, survivingRefs.distinct())
            }
        }
    }

    private suspend fun restoreGroupIntoEngine(db: RcsDatabase, groupId: ByteArray): Boolean {
        val row = db.mlsGroupDao().getByGroupId(groupId) ?: return false
        val blob = runCatching {
            keyMaterialStore.unwrapMlsEpochSecrets(row.groupId, row.epoch, row.epochSecretsWrapped)
        }.getOrNull() ?: return false
        return try {
            mlsEngine.importGroupState(groupId, blob)
            true
        } catch (_: Throwable) {
            false
        } finally {
            blob.fill(0)
        }
    }

    private suspend fun persistMlsGroupState(groupId: ByteArray, era: Long = 1L): Unit = mlsPersistMutex.withLock {
        val db = databaseRef.get() ?: return@withLock
        val epoch = mlsEngine.getGroupEpoch(groupId) ?: return@withLock
        val blob = mlsEngine.exportGroupState(groupId)
        try {
            val wrapped = keyMaterialStore.wrapMlsEpochSecrets(groupId, epoch, blob)
            db.mlsGroupDao().upsert(
                MlsGroupEntity(
                    groupId = groupId.copyOf(),
                    epoch = epoch,
                    era = era,
                    ratchetTreeBlob = ByteArray(0),
                    epochSecretsWrapped = wrapped,
                    pendingCommitsBlob = null,
                    updatedAtMs = System.currentTimeMillis(),
                ),
            )
        } finally {
            blob.fill(0)
        }
    }

    private suspend fun bootstrapMlsGroupForThread(
        cfg: RcsProvisioningConfig,
        groupId: ByteArray,
        peerSipUris: List<String>,
    ) {
        ensureMlsInitialized(cfg)
        val kds = buildKdsClient(cfg) ?: return
        val peerKps = peerSipUris.map { peerUri -> kds.fetchKeyPackage(peerUri) }
        val outcome = mlsEngine.createGroup(groupId, peerKps, era = 1L)
        persistMlsGroupState(groupId, outcome.era)
        val welcomeBytes = outcome.welcomeBytes
        if (welcomeBytes != null) {
            try {
                kds.postWelcome(
                    groupId = groupId,
                    epoch = outcome.newEpoch,
                    recipientSipUris = peerSipUris,
                    welcomeBytes = welcomeBytes,
                    commitBytes = outcome.commitBytes.takeIf { it.isNotEmpty() },
                    groupInfoBytes = outcome.groupInfoBytes,
                    era = outcome.era,
                    senderSipUri = cfg.impuSipUri,
                )
            } catch (_: KdsEpochConflictException) {
                mlsEngine.rollbackPendingCommit(groupId)
            }
        }
    }

    private suspend fun drainPendingWelcomes(cfg: RcsProvisioningConfig): Int {
        val db = databaseRef.get() ?: return 0
        val kds = buildKdsClient(cfg) ?: return 0
        val welcomes = runCatching { kds.fetchWelcomes(cfg.impuSipUri) }.getOrDefault(emptyList())
        var joined = 0
        for (item in welcomes) {
            val groupId = joinWelcomeAndCommitAtomically(
                db = db,
                welcomeBytes = item.decodeWelcomeBytes(),
                era = item.era.coerceAtLeast(1L),
                senderSipUri = item.senderSipUri,
            ) ?: continue
            joined++
            ensureThreadExistsForMlsGroup(db, groupId, item.senderSipUri)
        }
        return joined
    }

    /**
     * Joins an MLS Welcome, builds its wrapped [MlsGroupEntity], and atomically consumes the
     * one-time [MlsKeyPackageEntity] while persisting the group inside a single Room `@Transaction`.
     */
    private suspend fun joinWelcomeAndCommitAtomically(
        db: RcsDatabase,
        welcomeBytes: ByteArray,
        era: Long,
        senderSipUri: String,
    ): ByteArray? = mlsPersistMutex.withLock {
        val (groupId, consumedRefHex) = runCatching {
            mlsEngine.joinFromWelcomeReturningConsumedRef(welcomeBytes)
        }.getOrNull() ?: return@withLock null

        val epoch = mlsEngine.getGroupEpoch(groupId) ?: return@withLock null
        val blob = mlsEngine.exportGroupState(groupId)
        val groupEntity = try {
            val wrapped = keyMaterialStore.wrapMlsEpochSecrets(groupId, epoch, blob)
            MlsGroupEntity(
                groupId = groupId.copyOf(),
                epoch = epoch,
                era = era,
                ratchetTreeBlob = ByteArray(0),
                epochSecretsWrapped = wrapped,
                pendingCommitsBlob = null,
                updatedAtMs = System.currentTimeMillis(),
            )
        } finally {
            blob.fill(0)
        }

        val consumed = db.mlsKeyPackageDao().consumeKeyPackageAndPersistGroup(consumedRefHex, groupEntity)
        if (consumed == null) {
            // Fallback only if KeyPackage predated Room persistence; never drop a valid joined group.
            db.mlsGroupDao().upsert(groupEntity)
        }
        removeTrackedKeyPackageRef(dataStoreRef.get(), consumedRefHex)
        groupId
    }

    private suspend fun ensureThreadExistsForMlsGroup(
        db: RcsDatabase,
        groupId: ByteArray,
        senderSipUri: String,
    ): ThreadEntity {
        db.threadDao().getByMlsGroupId(groupId)?.let { return it }
        val threadId = String(groupId, Charsets.UTF_8)
            .takeIf { it.isNotBlank() && it.all { ch -> ch.code in 0x20..0x7E } }
            ?: UUID.randomUUID().toString()
        val existingById = db.threadDao().getById(threadId)
        if (existingById != null) {
            db.threadDao().bindMlsGroup(threadId, groupId, mlsEngine.tier.name)
            return existingById.copy(mlsGroupId = groupId)
        }
        val members = mlsEngine.getGroupMemberUris(groupId)
        val selfUri = activeConfigInMemory?.impuSipUri
        val peers = members.filter { it != selfUri }.ifEmpty { listOf(senderSipUri) }
        val isGroup = peers.size > 1
        val title = peers.joinToString(", ") { formatDisplayFromSipUri(it) }
        val entity = ThreadEntity(
            id = threadId,
            isGroup = isGroup,
            title = title,
            lastTimestampMs = System.currentTimeMillis(),
            mlsGroupId = groupId.copyOf(),
            mlsTier = mlsEngine.tier.name,
        )
        db.threadDao().upsert(entity)
        val participants = peers.map { uri ->
            ParticipantEntity(
                threadId = threadId,
                sipUri = uri,
                displayName = formatDisplayFromSipUri(uri),
                phoneE164 = extractPhoneFromSipUri(uri),
                role = ParticipantRole.MEMBER,
            )
        }
        db.participantDao().upsertAll(participants)
        return entity
    }

    private suspend fun connectTransportIfNeeded(cfg: RcsProvisioningConfig): Result<Unit> =
        transportMutex.withLock {
            val mode = _provisioningMode.value
            val current = activeTransport
            val desired: RcsTransport = when {
                mode == ProvisioningMode.DOCKER_LAB && current is DirectSipMsrpTransport -> current
                mode == ProvisioningMode.LIGHTOS_CARRIER_IMS && current is LightOsImsBridgeTransport -> current
                else -> {
                    runCatching { current?.disconnect() }
                    if (mode == ProvisioningMode.DOCKER_LAB) {
                        DirectSipMsrpTransport(
                            mode = ProvisioningMode.DOCKER_LAB,
                            labCaPem = activeLabCaPem(),
                            scope = scope,
                        )
                    } else {
                        LightOsImsBridgeTransport(
                            subscriptionId = 0,
                            provisioningIpc = DefaultLightOsProvisioningIpc,
                        )
                    }.also { installTransport(it) }
                }
            }
            if (desired.state.value == TransportState.REGISTERED) {
                return@withLock Result.success(Unit)
            }
            desired.connect(cfg)
        }

    private fun installTransport(transport: RcsTransport) {
        activeTransport = transport
        transportStateJob?.cancel()
        transportEventsJob?.cancel()
        transportStateJob = scope.launch {
            transport.state.collect { st ->
                _transportState.value = st
            }
        }
        transportEventsJob = scope.launch {
            transport.incomingEvents.collect { event ->
                handleIncomingTransportEvent(event)
            }
        }
    }

    private suspend fun drainMailboxInternal(cfg: RcsProvisioningConfig): Int {
        val transport = activeTransport ?: run {
            if (_provisioningMode.value == ProvisioningMode.DOCKER_LAB) {
                DirectSipMsrpTransport(
                    mode = ProvisioningMode.DOCKER_LAB,
                    labCaPem = activeLabCaPem(),
                    scope = scope,
                ).also { installTransport(it) }
            } else {
                LightOsImsBridgeTransport(
                    subscriptionId = 0,
                    provisioningIpc = DefaultLightOsProvisioningIpc,
                ).also { installTransport(it) }
            }
        }
        if (transport is DirectSipMsrpTransport) {
            // Two-phase drain: fetch (ack=false) -> decode & durably persist to Room -> ack persisted IDs.
            val records = transport.fetchPendingMailbox(cfg)
            if (records.isEmpty()) return 0
            val persistedItemIds = ArrayList<String>(records.size)
            for (record in records) {
                val event = transport.decodeMailboxRecord(record) ?: continue
                val committed = runCatching {
                    handleIncomingTransportEvent(event)
                }.isSuccess
                if (committed) {
                    persistedItemIds.add(record.itemId)
                }
            }
            if (persistedItemIds.isNotEmpty()) {
                transport.ackPendingMailbox(cfg, persistedItemIds)
            }
            return persistedItemIds.size
        }
        return transport.drainPendingMailbox(cfg)
    }

    private suspend fun handleIncomingTransportEvent(event: IncomingTransportEvent) {
        val db = databaseRef.get() ?: return
        when (event) {
            is IncomingTransportEvent.MessageReceived -> handleIncomingMessage(db, event)
            is IncomingTransportEvent.DeliveryReportReceived -> {
                val mapped = when (event.type) {
                    ImdnType.DELIVERED -> DeliveryState.DELIVERED
                    ImdnType.DISPLAYED -> DeliveryState.READ
                    ImdnType.FAILED -> DeliveryState.FAILED
                }
                if (mapped == DeliveryState.FAILED) {
                    db.messageDao().updateDeliveryState(event.targetMessageId, mapped)
                } else {
                    db.messageDao().advanceDeliveryState(event.targetMessageId, mapped)
                }
            }
            is IncomingTransportEvent.TypingIndicatorReceived -> {
                val threadId = event.contributionId
                typingExpiryJobs.remove(threadId)?.cancel()
                if (event.isComposing) {
                    val label = formatDisplayFromSipUri(event.fromSipUri)
                    _typingByThread.update { it + (threadId to label) }
                    typingExpiryJobs[threadId] = scope.launch {
                        delay(event.refreshSeconds.coerceIn(5, 120) * 1_000L)
                        _typingByThread.update { it - threadId }
                    }
                } else {
                    _typingByThread.update { it - threadId }
                }
            }
        }
    }

    private suspend fun handleIncomingMessage(
        db: RcsDatabase,
        event: IncomingTransportEvent.MessageReceived,
    ) {
        val normalizedType = event.contentType.substringBefore(';').trim().lowercase()
        var effectiveContentType = normalizedType
        var effectiveBody = event.payload
        var effectiveSender = event.senderSipUri
        var isEncrypted = false
        var mlsEpoch: Long? = null
        var resolvedGroupId: ByteArray? = null

        if (normalizedType == CpimImdnCodec.CONTENT_TYPE_MLS) {
            val processed = runCatching { mlsEngine.processIncomingMessage(event.payload) }
                .getOrElse {
                    // Attempt Welcome join if delivery service sent raw MLS Welcome in CPIM body.
                    val joinedGroup = joinWelcomeAndCommitAtomically(
                        db = db,
                        welcomeBytes = event.payload,
                        era = 1L,
                        senderSipUri = event.senderSipUri,
                    )
                    if (joinedGroup != null) {
                        ensureThreadExistsForMlsGroup(db, joinedGroup, event.senderSipUri)
                    }
                    return
                }
            when (processed) {
                is MlsProcessOutcome.ApplicationMessage -> {
                    effectiveContentType = processed.contentType.substringBefore(';').trim().lowercase()
                    effectiveBody = processed.body
                    effectiveSender = processed.senderCredentialUri.ifBlank { event.senderSipUri }
                    isEncrypted = true
                    mlsEpoch = processed.epoch
                    resolvedGroupId = processed.groupId
                    persistMlsGroupState(processed.groupId)
                }
                is MlsProcessOutcome.CommitApplied -> {
                    persistMlsGroupState(processed.groupId, processed.era.coerceAtLeast(1L))
                    ensureThreadExistsForMlsGroup(db, processed.groupId, event.senderSipUri)
                    return
                }
                is MlsProcessOutcome.ProposalQueued -> return
            }
        }

        val thread = resolveOrCreateThreadForInbound(
            db = db,
            contributionId = event.contributionId,
            senderSipUri = effectiveSender,
            recipientUris = event.recipientUris,
            isGroup = event.isGroup,
            mlsGroupId = resolvedGroupId,
        )

        var bodyText: String
        var attachmentToSave: AttachmentEntity? = null
        var fileInfoToDownload: MlsRcsFileInfo? = null

        when (effectiveContentType) {
            CpimImdnCodec.CONTENT_TYPE_MLS_FILE_INFO -> {
                val info = HttpFileTransferClient.decodeMlsFileInfo(effectiveBody)
                if (info != null && HttpFileTransferClient.SAFE_FILE_ID_REGEX.matches(info.fileId)) {
                    val isAudio = info.mimeType.startsWith("audio/", ignoreCase = true)
                    val safeDisplayName = sanitizeFileName(info.fileName)
                    bodyText = if (isAudio) {
                        "[Voice ${formatDurationShort(info.durationMs ?: 0L)}]"
                    } else {
                        "[Photo] $safeDisplayName"
                    }
                    // Always generate a fresh local UUID as Room PK; never trust remote info.fileId as PK.
                    val localAttId = UUID.randomUUID().toString()
                    attachmentToSave = AttachmentEntity(
                        id = localAttId,
                        messageId = event.messageId,
                        mimeType = info.mimeType,
                        fileName = safeDisplayName,
                        sizeBytes = info.plaintextSizeBytes,
                        durationMs = info.durationMs,
                        remoteUrl = info.downloadUrl,
                        mediaKeyWrapped = wrapFileInfoKey(localAttId, info),
                        sha256Hex = info.plaintextSha256Hex,
                        transferState = AttachmentTransferState.PENDING,
                    )
                    fileInfoToDownload = info
                } else if (info != null) {
                    bodyText = "[Blocked attachment: invalid file ID]"
                } else {
                    bodyText = "[Encrypted attachment]"
                }
            }
            CpimImdnCodec.CONTENT_TYPE_FT_HTTP_XML -> {
                val desc = HttpFileTransferClient.parseGsmaFtHttpXml(String(effectiveBody, Charsets.UTF_8))
                bodyText = "[File] ${desc?.fileName ?: "Attachment"}"
            }
            else -> {
                bodyText = String(effectiveBody, Charsets.UTF_8)
            }
        }

        val isCurrentlyOpen = activeOpenThreadId == thread.id
        val inserted = db.messageDao().insertIdempotentAndTouchThread(
            message = MessageEntity(
                id = event.messageId,
                threadId = thread.id,
                senderSipUri = effectiveSender,
                direction = MessageDirection.IN,
                bodyText = bodyText,
                contentType = effectiveContentType,
                sentAtMs = event.sentAtEpochMs,
                receivedAtMs = System.currentTimeMillis(),
                deliveryState = if (isCurrentlyOpen) DeliveryState.READ else DeliveryState.DELIVERED,
                isEncrypted = isEncrypted,
                mlsEpoch = mlsEpoch,
            ),
            preview = bodyText.take(80),
            unreadDelta = if (isCurrentlyOpen) 0 else 1,
        )

        if (inserted) {
            attachmentToSave?.let { att ->
                db.attachmentDao().upsert(att)
                if (fileInfoToDownload != null && fileInfoToDownload.plaintextSizeBytes <= 2_500_000L) {
                    scope.launch {
                        downloadAttachment(att.id)
                    }
                }
            }
            val transport = activeTransport
            if (transport != null && ImdnType.DELIVERED in event.requestedImdn) {
                runCatching {
                    transport.sendImdn(event.messageId, effectiveSender, ImdnType.DELIVERED)
                }
            }
            if (transport != null && isCurrentlyOpen && ImdnType.DISPLAYED in event.requestedImdn) {
                runCatching {
                    transport.sendImdn(event.messageId, effectiveSender, ImdnType.DISPLAYED)
                }
            }
            if (!isCurrentlyOpen) {
                postAggregatedUnreadNotification()
            }
        }
    }

    private suspend fun attemptSendQueuedMessage(
        db: RcsDatabase,
        thread: ThreadEntity,
        message: MessageEntity,
        existingAttempt: Int = 0,
    ): Boolean {
        val cfg = activeConfigInMemory ?: return false
        val attachments = db.attachmentDao().getByMessage(message.id)
        val isMediaMessage = message.contentType == CpimImdnCodec.CONTENT_TYPE_MLS_FILE_INFO ||
            attachments.isNotEmpty()

        val outcome = if (isMediaMessage) {
            val uploadedAtt = attachments.firstOrNull {
                !it.remoteUrl.isNullOrBlank() && it.mediaKeyWrapped != null
            }
            if (uploadedAtt == null) {
                SendOutcome.PermanentError(400, "Media attachment missing uploaded descriptor")
            } else {
                val rawInfo = runCatching {
                    keyMaterialStore.unwrapMediaKey(uploadedAtt.id, uploadedAtt.mediaKeyWrapped!!)
                }.getOrNull()
                val fileInfo = if (rawInfo != null) {
                    try {
                        HttpFileTransferClient.decodeMlsFileInfo(rawInfo)
                    } finally {
                        rawInfo.fill(0)
                    }
                } else {
                    null
                }
                if (fileInfo == null) {
                    SendOutcome.PermanentError(400, "Unable to unwrap media attachment descriptor")
                } else {
                    val descriptorBytes = HttpFileTransferClient.encodeMlsFileInfo(fileInfo)
                    sendInnerPayloadOverTransport(
                        db = db,
                        cfg = cfg,
                        thread = thread,
                        messageId = message.id,
                        innerContentType = CpimImdnCodec.CONTENT_TYPE_MLS_FILE_INFO,
                        innerPayload = descriptorBytes,
                        sentAtMs = message.sentAtMs,
                    )
                }
            }
        } else {
            sendInnerPayloadOverTransport(
                db = db,
                cfg = cfg,
                thread = thread,
                messageId = message.id,
                innerContentType = CpimImdnCodec.CONTENT_TYPE_TEXT_PLAIN,
                innerPayload = message.bodyText.toByteArray(Charsets.UTF_8),
                sentAtMs = message.sentAtMs,
            )
        }

        return when (outcome) {
            is SendOutcome.Accepted -> {
                db.messageDao().updateDeliveryState(message.id, DeliveryState.SENT)
                db.outboxDao().remove(message.id)
                true
            }
            is SendOutcome.RetryableError -> {
                val nextAttempt = existingAttempt + 1
                if (nextAttempt >= MAX_OUTBOX_ATTEMPTS) {
                    db.messageDao().updateDeliveryState(message.id, DeliveryState.FAILED)
                    db.outboxDao().remove(message.id)
                } else {
                    val backoff = OUTBOX_BACKOFF_MS[nextAttempt.coerceAtMost(OUTBOX_BACKOFF_MS.lastIndex)]
                    db.outboxDao().markRetry(
                        messageId = message.id,
                        attemptCount = nextAttempt,
                        nextRetryAtMs = System.currentTimeMillis() + backoff,
                        lastError = outcome.reason,
                    )
                }
                false
            }
            is SendOutcome.PermanentError -> {
                db.messageDao().updateDeliveryState(message.id, DeliveryState.FAILED)
                db.outboxDao().remove(message.id)
                false
            }
        }
    }

    private suspend fun sendInnerPayloadOverTransport(
        db: RcsDatabase,
        cfg: RcsProvisioningConfig,
        thread: ThreadEntity,
        messageId: String,
        innerContentType: String,
        innerPayload: ByteArray,
        sentAtMs: Long,
    ): SendOutcome {
        val connResult = connectTransportIfNeeded(cfg)
        if (connResult.isFailure) {
            return SendOutcome.RetryableError(null, connResult.exceptionOrNull()?.message ?: "Offline")
        }
        val transport = activeTransport
            ?: return SendOutcome.RetryableError(null, "Transport unavailable")
        val peerUris = db.participantDao().getByThread(thread.id)
            .filter { it.role != ParticipantRole.SELF && it.sipUri != cfg.impuSipUri }
            .map { it.sipUri }
            .distinct()
        if (peerUris.isEmpty()) {
            return SendOutcome.PermanentError(400, "Thread has no peer recipient URI")
        }
        val destination = if (thread.isGroup) {
            "sip:group-${thread.id.take(12)}@${cfg.homeDomain}"
        } else {
            peerUris.first()
        }

        var cpimInnerType = innerContentType
        var cpimInnerBody = innerPayload

        val groupId = thread.mlsGroupId
        if (cfg.mlsEnabled && groupId != null) {
            // Fail-closed E2EE: NEVER silently downgrade an MLS-enabled thread to plaintext.
            if (mlsEngine.getGroupEpoch(groupId) == null) {
                restoreGroupIntoEngine(db, groupId)
            }
            if (mlsEngine.getGroupEpoch(groupId) == null) {
                runCatching { bootstrapMlsGroupForThread(cfg, groupId, peerUris) }
            }
            if (mlsEngine.getGroupEpoch(groupId) == null) {
                return SendOutcome.RetryableError(
                    null,
                    "MLS group session not established; refusing plaintext downgrade",
                )
            }
            val encryptedResult = runCatching {
                mlsEngine.encryptApplicationMessage(groupId, innerContentType, innerPayload)
            }
            val encrypted = encryptedResult.getOrElse { err ->
                return SendOutcome.RetryableError(
                    null,
                    "MLS encryption failed: ${err.message ?: "unknown error"}",
                )
            }
            cpimInnerType = CpimImdnCodec.CONTENT_TYPE_MLS
            cpimInnerBody = encrypted.wireBytes
            persistMlsGroupState(groupId, encrypted.era.coerceAtLeast(1L))
        }

        val cpimRecipients = if (thread.isGroup) peerUris else listOf(destination)
        val cpimBytes = CpimImdnCodec.encodeCpim(
            CpimMessage(
                from = cfg.impuSipUri,
                to = cpimRecipients,
                dateTimeIso = CpimImdnCodec.formatIsoUtc(sentAtMs),
                messageId = messageId,
                requestedImdn = setOf(ImdnType.DELIVERED, ImdnType.DISPLAYED),
                innerContentType = cpimInnerType,
                body = cpimInnerBody,
            ),
        )
        val frame = OutboundRcsFrame(
            messageId = messageId,
            contributionId = thread.id,
            destinationUri = destination,
            contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
            cpimBytes = cpimBytes,
            requestDeliveryReport = true,
            requestReadReport = true,
        )
        return if (thread.isGroup && transport is DirectSipMsrpTransport) {
            val groupIdHex = thread.mlsGroupId?.toHexLower() ?: thread.id
            val extraHeaders = mapOf(
                DirectSipMsrpTransport.HEADER_GROUP_ID to groupIdHex,
                DirectSipMsrpTransport.HEADER_GROUP_MEMBERS to peerUris.joinToString(","),
            )
            transport.send(frame, extraHeaders)
        } else {
            transport.send(frame)
        }
    }

    private suspend fun resolveOrCreateThreadForInbound(
        db: RcsDatabase,
        contributionId: String,
        senderSipUri: String,
        recipientUris: List<String>,
        isGroup: Boolean,
        mlsGroupId: ByteArray?,
    ): ThreadEntity {
        if (mlsGroupId != null) {
            db.threadDao().getByMlsGroupId(mlsGroupId)?.let { return it }
        }
        db.threadDao().getById(contributionId)?.let { return it }
        if (!isGroup) {
            findDirectThreadForPeer(db, senderSipUri)?.let { return it }
        }
        val title = if (isGroup) {
            val all = (listOf(senderSipUri) + recipientUris)
                .filter { it != activeConfigInMemory?.impuSipUri }
                .distinct()
            all.joinToString(", ") { formatDisplayFromSipUri(it) }.ifBlank { "Group Chat" }
        } else {
            formatDisplayFromSipUri(senderSipUri)
        }
        val entity = ThreadEntity(
            id = contributionId.ifBlank { UUID.randomUUID().toString() },
            isGroup = isGroup,
            title = title,
            lastTimestampMs = System.currentTimeMillis(),
            mlsGroupId = mlsGroupId?.copyOf(),
            mlsTier = mlsEngine.tier.name,
        )
        db.threadDao().upsert(entity)
        db.participantDao().upsert(
            ParticipantEntity(
                threadId = entity.id,
                sipUri = senderSipUri,
                displayName = formatDisplayFromSipUri(senderSipUri),
                phoneE164 = extractPhoneFromSipUri(senderSipUri),
                role = ParticipantRole.MEMBER,
            ),
        )
        return entity
    }

    private suspend fun findDirectThreadForPeer(db: RcsDatabase, peerSipUri: String): ThreadEntity? {
        // Query Room directly (not in-memory _threads.value) so cold background @LightJob syncs
        // never create duplicate 1:1 threads.
        val summaries = db.threadDao().observeSummaries().first()
        for (summary in summaries) {
            if (summary.isGroup) continue
            val participants = db.participantDao().getByThread(summary.id)
            if (participants.any { it.sipUri.equals(peerSipUri, ignoreCase = true) }) {
                return db.threadDao().getById(summary.id)
            }
        }
        return null
    }

    private suspend fun resolveDestinationUri(db: RcsDatabase, threadId: String): String? {
        val thread = db.threadDao().getById(threadId) ?: return null
        val participants = db.participantDao().getByThread(threadId)
        val selfUri = activeConfigInMemory?.impuSipUri
        val peers = participants.filter { it.role != ParticipantRole.SELF && it.sipUri != selfUri }
        return if (thread.isGroup) {
            val domain = activeConfigInMemory?.homeDomain ?: "ims.lab.local"
            "sip:group-${thread.id.take(12)}@$domain"
        } else {
            peers.firstOrNull()?.sipUri
        }
    }

    private fun wrapFileInfoKey(attachmentId: String, fileInfo: MlsRcsFileInfo): ByteArray {
        val raw = HttpFileTransferClient.encodeMlsFileInfo(fileInfo)
        return try {
            keyMaterialStore.wrapMediaKey(attachmentId, raw)
        } finally {
            raw.fill(0)
        }
    }

    private fun buildHttpFileTransferClient(): HttpFileTransferClient =
        HttpFileTransferClient(
            mode = _provisioningMode.value,
            labCaPem = activeLabCaPem(),
        )

    private fun buildKdsClient(cfg: RcsProvisioningConfig): KdsClient? {
        val baseUri = cfg.kdsBaseUri?.takeIf { it.startsWith("https://", ignoreCase = true) } ?: return null
        val okHttp = TlsSocketFactory.buildOkHttpClient(
            TlsConfig(
                mode = _provisioningMode.value,
                labCaPem = activeLabCaPem(),
            ),
        )
        return KdsClient(
            baseUrl = baseUri,
            httpClient = okHttp,
            bearerToken = activeLabConfigInMemory?.acsAuthToken,
        )
    }

    private fun activeLabCaPem(): String? =
        if (_provisioningMode.value == ProvisioningMode.DOCKER_LAB) {
            activeLabConfigInMemory?.labCaPem
        } else {
            null
        }

    private fun scheduleOutboxRetryWorker() {
        appContextRef.get()?.let { appCtx ->
            LightWork.enqueue(appCtx, RCS_JOB_OUTBOX_RETRY)
        }
    }

    private fun normalizeE164(raw: String): String {
        val digits = raw.filter { it.isDigit() }
        return when {
            raw.trim().startsWith("+") && digits.length >= 7 -> "+$digits"
            digits.length == 10 -> "+1$digits"
            digits.length == 11 && digits.startsWith("1") -> "+$digits"
            else -> "+$digits"
        }
    }

    private fun extractPhoneFromSipUri(sipUri: String): String? {
        val user = sipUri.removePrefix("sip:").removePrefix("sips:").substringBefore('@')
        return user.takeIf { it.startsWith("+") || it.all(Char::isDigit) }
    }

    private fun formatDisplayFromSipUri(sipUri: String): String =
        sipUri.removePrefix("sip:").removePrefix("sips:").substringBefore('@').ifBlank { sipUri }

    private suspend fun loadTrackedKeyPackageRefs(ds: DataStore<Preferences>?): List<String> {
        val raw = ds?.let { runCatching { it.data.first()[KEY_MLS_ACTIVE_KP_REFS] }.getOrNull() }
            ?: return emptyList()
        return runCatching {
            json.decodeFromString(ListSerializer(String.serializer()), raw)
        }.getOrDefault(emptyList())
    }

    private suspend fun saveTrackedKeyPackageRefs(ds: DataStore<Preferences>?, refs: List<String>) {
        if (ds == null) return
        runCatching {
            val encoded = json.encodeToString(ListSerializer(String.serializer()), refs)
            ds.edit { it[KEY_MLS_ACTIVE_KP_REFS] = encoded }
        }
    }

    private suspend fun removeTrackedKeyPackageRef(ds: DataStore<Preferences>?, refHex: String) {
        if (ds == null) return
        val remaining = loadTrackedKeyPackageRefs(ds).filterNot { it == refHex }
        saveTrackedKeyPackageRefs(ds, remaining)
    }

    private fun sanitizeFileName(raw: String): String =
        raw.substringAfterLast('/')
            .substringAfterLast('\\')
            .replace(Regex("""[^A-Za-z0-9._-]"""), "_")
            .trimStart('.')
            .take(64)
            .ifBlank { "media.bin" }

    private fun ByteArray.toHexLower(): String {
        val chars = CharArray(size * 2)
        val hex = "0123456789abcdef"
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            chars[i * 2] = hex[v ushr 4]
            chars[i * 2 + 1] = hex[v and 0x0F]
        }
        return String(chars)
    }

    private fun formatDurationShort(durationMs: Long): String {
        val totalSec = (durationMs / 1_000L).coerceAtLeast(0L)
        return "%d:%02d".format(totalSec / 60L, totalSec % 60L)
    }
}
