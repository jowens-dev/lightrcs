package io.lightrcs.ui

import android.graphics.BitmapFactory
import android.view.KeyEvent
import androidx.annotation.Keep
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewModelScope
import com.thelightphone.sdk.LightScreen
import com.thelightphone.sdk.LightViewModel
import com.thelightphone.sdk.SealedLightActivity
import com.thelightphone.sdk.SimpleLightScreen
import com.thelightphone.sdk.audio.DefaultLightAudio
import com.thelightphone.sdk.audio.LightAudioPlayback
import com.thelightphone.sdk.audio.LightAudioPlayer
import com.thelightphone.sdk.audio.LightAudioUsage
import com.thelightphone.sdk.audio.LightPlayerSpec
import com.thelightphone.sdk.textentry.LightTextEditResult
import com.thelightphone.sdk.ui.LightTheme
import com.thelightphone.sdk.ui.LightThemeController
import com.thelightphone.sdk.ui.LightThemeTokens
import com.thelightphone.sdk.ui.lightClickable
import io.lightrcs.RcsRuntime
import io.lightrcs.data.AttachmentEntity
import io.lightrcs.data.AttachmentTransferState
import io.lightrcs.data.DeliveryState
import io.lightrcs.data.MessageDirection
import io.lightrcs.data.MessageEntity
import io.lightrcs.data.ParticipantEntity
import io.lightrcs.data.ThreadSummaryView
import io.lightrcs.mls.MlsEngineTier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

internal enum class ConversationOverlay {
    NONE,
    INLINE_T9,
    VOICE_RECORDER,
    MORE_MENU,
}

@Keep
class ConversationViewModel(
    val threadId: String,
) : LightViewModel<Unit>() {

    companion object {
        const val MORE_ATTACH_PHOTO: Int = 0
        const val MORE_SYNC_NOW: Int = 1
        const val MORE_DIAGNOSTICS: Int = 2
        const val MORE_RESET_E2EE: Int = 3
        const val MORE_ITEM_COUNT: Int = 4
        const val MAX_DECODED_IMAGE_EDGE_PX: Int = 1080
    }

    private val _summary = MutableStateFlow<ThreadSummaryView?>(null)
    val summary: StateFlow<ThreadSummaryView?> = _summary.asStateFlow()

    private val _messages = MutableStateFlow<List<MessageEntity>>(emptyList())
    val messages: StateFlow<List<MessageEntity>> = _messages.asStateFlow()

    private val _attachmentsByMsg = MutableStateFlow<Map<String, List<AttachmentEntity>>>(emptyMap())
    val attachmentsByMsg: StateFlow<Map<String, List<AttachmentEntity>>> = _attachmentsByMsg.asStateFlow()

    private val _participantsByUri = MutableStateFlow<Map<String, ParticipantEntity>>(emptyMap())
    val participantsByUri: StateFlow<Map<String, ParticipantEntity>> = _participantsByUri.asStateFlow()

    val typingByThread: StateFlow<Map<String, String>> = RcsRuntime.typingByThread

    private val _focusedMsgIndex = MutableStateFlow(-1)
    val focusedMsgIndex: StateFlow<Int> = _focusedMsgIndex.asStateFlow()

    private val _overlay = MutableStateFlow(ConversationOverlay.NONE)
    internal val overlay: StateFlow<ConversationOverlay> = _overlay.asStateFlow()

    private val _moreFocusIndex = MutableStateFlow(0)
    val moreFocusIndex: StateFlow<Int> = _moreFocusIndex.asStateFlow()

    private val _composerState = MutableStateFlow(T9MultiTapState())
    val composerState: StateFlow<T9MultiTapState> = _composerState.asStateFlow()

    private val _playingAttachmentId = MutableStateFlow<String?>(null)
    val playingAttachmentId: StateFlow<String?> = _playingAttachmentId.asStateFlow()

    private val _statusToast = MutableStateFlow<String?>(null)
    val statusToast: StateFlow<String?> = _statusToast.asStateFlow()

    init {
        viewModelScope.launch {
            RcsRuntime.observeThreadSummary(threadId).collect { _summary.value = it }
        }
        viewModelScope.launch {
            RcsRuntime.observeMessages(threadId).collect { list ->
                val wasAtEnd = _focusedMsgIndex.value < 0 || _focusedMsgIndex.value >= _messages.value.lastIndex
                _messages.value = list
                if (list.isNotEmpty() && (wasAtEnd || _focusedMsgIndex.value >= list.size)) {
                    _focusedMsgIndex.value = list.lastIndex
                }
            }
        }
        viewModelScope.launch {
            RcsRuntime.observeAttachments(threadId).collect { list ->
                _attachmentsByMsg.value = list.groupBy { it.messageId }
            }
        }
        viewModelScope.launch {
            RcsRuntime.observeParticipants(threadId).collect { list ->
                _participantsByUri.value = list.associateBy { it.sipUri }
            }
        }
    }

    override fun onScreenShow(screen: SimpleLightScreen<Unit>) {
        super.onScreenShow(screen)
        RcsRuntime.setActiveOpenThread(threadId)
        viewModelScope.launch {
            RcsRuntime.markThreadRead(threadId)
        }
    }

    override fun onScreenHide(screen: SimpleLightScreen<Unit>) {
        super.onScreenHide(screen)
        RcsRuntime.setActiveOpenThread(null)
    }

    override fun onAppPause() {
        super.onAppPause()
        RcsRuntime.onAppPause()
    }

    override fun onBackPressed(): Boolean {
        if (_overlay.value != ConversationOverlay.NONE) {
            closeOverlay()
            return true
        }
        return false
    }

    fun closeOverlay() {
        val wasInline = _overlay.value == ConversationOverlay.INLINE_T9
        _overlay.value = ConversationOverlay.NONE
        if (wasInline) {
            viewModelScope.launch { RcsRuntime.sendTypingIndicator(threadId, false) }
        }
    }

    fun openInlineT9(initialDigit: Char? = null) {
        var state = T9MultiTapState()
        if (initialDigit != null) {
            state = state.onDigit(initialDigit, System.currentTimeMillis())
        }
        _composerState.value = state
        _overlay.value = ConversationOverlay.INLINE_T9
        viewModelScope.launch { RcsRuntime.sendTypingIndicator(threadId, true) }
    }

    fun openMoreMenu() {
        _moreFocusIndex.value = 0
        _overlay.value = ConversationOverlay.MORE_MENU
    }

    fun openVoiceOverlay() {
        _overlay.value = ConversationOverlay.VOICE_RECORDER
    }

    fun moveMessageFocus(delta: Int) {
        val count = _messages.value.size
        if (count <= 0) return
        val cur = _focusedMsgIndex.value.coerceIn(0, count - 1)
        _focusedMsgIndex.value = (cur + delta).coerceIn(0, count - 1)
    }

    fun setMessageFocus(index: Int) {
        val count = _messages.value.size
        if (count > 0) _focusedMsgIndex.value = index.coerceIn(0, count - 1)
    }

    fun moveMoreFocus(delta: Int) {
        _moreFocusIndex.update { FlipKeyMap.wrapIndex(it, delta, MORE_ITEM_COUNT) }
    }

    fun updateComposer(transform: (T9MultiTapState) -> T9MultiTapState) {
        _composerState.update(transform)
    }

    fun sendText(text: String) {
        val clean = text.trim()
        if (clean.isEmpty()) return
        _overlay.value = ConversationOverlay.NONE
        _composerState.value = T9MultiTapState()
        viewModelScope.launch {
            RcsRuntime.sendTypingIndicator(threadId, false)
            val res = RcsRuntime.sendTextMessage(threadId, clean)
            res.onFailure { err ->
                _statusToast.value = err.message ?: "Failed to queue message"
            }
        }
    }

    fun sendVoiceDraft(file: File, durationMs: Long) {
        _overlay.value = ConversationOverlay.NONE
        viewModelScope.launch {
            _statusToast.value = "Encrypting voice note..."
            val res = RcsRuntime.sendVoiceNote(threadId, file, durationMs)
            _statusToast.value = res.fold(
                onSuccess = { null },
                onFailure = { err -> err.message ?: "Voice send failed" },
            )
        }
    }

    fun syncNow() {
        _overlay.value = ConversationOverlay.NONE
        viewModelScope.launch {
            _statusToast.value = "Syncing..."
            val n = RcsRuntime.syncMailboxNow(triggeredByBackground = false)
            _statusToast.value = if (n > 0) "$n new message(s)" else "Up to date"
        }
    }

    fun resetThreadE2ee() {
        _overlay.value = ConversationOverlay.NONE
        val gid = _summary.value?.mlsGroupId ?: return
        viewModelScope.launch {
            val res = RcsRuntime.resetGroupE2ee(gid)
            _statusToast.value = res.fold(
                onSuccess = { "MLS E2EE group reset" },
                onFailure = { err -> err.message ?: "Reset failed" },
            )
        }
    }

    fun downloadAttachment(attachmentId: String) {
        viewModelScope.launch {
            _statusToast.value = "Downloading encrypted media..."
            val res = RcsRuntime.downloadAttachment(attachmentId)
            _statusToast.value = res.fold(
                onSuccess = { null },
                onFailure = { err -> err.message ?: "Download failed" },
            )
        }
    }

    fun setPlayingAttachment(attachmentId: String?) {
        _playingAttachmentId.value = attachmentId
    }

    fun focusedAudioAttachment(): AttachmentEntity? {
        val msg = _messages.value.getOrNull(_focusedMsgIndex.value) ?: return null
        return _attachmentsByMsg.value[msg.id]
            ?.firstOrNull { it.mimeType.startsWith("audio/", ignoreCase = true) }
    }

    fun focusedUndownloadedPhotoAttachment(): AttachmentEntity? {
        val msg = _messages.value.getOrNull(_focusedMsgIndex.value) ?: return null
        return _attachmentsByMsg.value[msg.id]
            ?.firstOrNull {
                it.mimeType.startsWith("image/", ignoreCase = true) && it.localRelPath == null
            }
    }
}

/**
 * Monochrome RCS message timeline with IMDN delivery glyphs (`...`, `v`, `vv`, `R`, `!`),
 * `[MLS-LAB]` / `[E2E]` badge, safe `BitmapFactory.decodeFile` received-photo rendering,
 * voice-note recording/playback, and Smart `REPLY` routing (auto-routing to [InlineT9Composer]
 * whenever `lightContext.textEntry.isKeyboardAvailable != true`).
 */
@Keep
class ConversationScreen(
    private val sealedActivity: SealedLightActivity,
    private val threadId: String,
) : LightScreen<Unit, ConversationViewModel>(sealedActivity) {

    private val voiceRecorder = VoiceRecorderController(sealedActivity)
    private var voicePlayer: LightAudioPlayer? = null

    override val viewModelClass: Class<ConversationViewModel>
        get() = ConversationViewModel::class.java

    override fun createViewModel(): ConversationViewModel = ConversationViewModel(threadId)

    override fun onScreenDestroy() {
        super.onScreenDestroy()
        voiceRecorder.release()
        voicePlayer?.release()
        voicePlayer = null
    }

    /**
     * Smart `REPLY` routing (Spec §2.6 & AC-4 #14):
     * - If `lightContext.textEntry.isKeyboardAvailable == true` -> invokes SDK `editText(...)`
     * - If `false` or `null` -> auto-routes straight to hardware-native [InlineT9Composer]
     *   (never trapping a non-touch Flip user in touch-only `TextEditorScreen`).
     */
    private fun triggerSmartReply() {
        val keyboardAvailable = lightContext.textEntry.isKeyboardAvailable == true
        if (keyboardAvailable) {
            val title = viewModel.summary.value?.title ?: "Reply"
            editText(
                title = title,
                text = "",
                singleLine = false,
                autoCapitalize = true,
                submitLabel = "SEND",
            ) { result ->
                when (result) {
                    is LightTextEditResult.Submitted -> viewModel.sendText(result.text)
                    is LightTextEditResult.BottomBarItem -> viewModel.sendText(result.text)
                    LightTextEditResult.Cancelled -> Unit
                }
            }
        } else {
            viewModel.openInlineT9()
        }
    }

    private fun startVoiceRecording() {
        val draftsDir = RcsRuntime.getDraftsDirectory() ?: return
        stopVoicePlayback()
        voiceRecorder.start(draftsDir)
        viewModel.openVoiceOverlay()
    }

    private fun finishAndSendVoice() {
        val finished = voiceRecorder.stopAndFinish()
        if (finished != null) {
            viewModel.sendVoiceDraft(finished.first, finished.second)
        } else {
            viewModel.closeOverlay()
        }
    }

    private fun cancelVoiceRecording() {
        voiceRecorder.cancel()
        viewModel.closeOverlay()
    }

    private fun togglePlayVoiceAttachment(attachment: AttachmentEntity) {
        val currentlyPlaying = viewModel.playingAttachmentId.value
        if (currentlyPlaying == attachment.id) {
            stopVoicePlayback()
            return
        }
        val relPath = attachment.localRelPath
        if (relPath == null) {
            viewModel.downloadAttachment(attachment.id)
            return
        }
        val file = RcsRuntime.resolveMediaFile(relPath) ?: return
        stopVoicePlayback()
        val player = DefaultLightAudio(sealedActivity).newPlayer(
            LightPlayerSpec(
                usage = LightAudioUsage.Speech,
                playback = LightAudioPlayback.Attached,
            ),
        )
        voicePlayer = player
        player.setSource(file)
        player.play()
        viewModel.setPlayingAttachment(attachment.id)
    }

    private fun stopVoicePlayback() {
        voicePlayer?.stop()
        voicePlayer?.release()
        voicePlayer = null
        viewModel.setPlayingAttachment(null)
    }

    private fun executeMoreAction(index: Int) {
        when (index) {
            ConversationViewModel.MORE_ATTACH_PHOTO -> {
                viewModel.closeOverlay()
                navigateTo({ AttachmentPickerScreen(it, threadId) })
            }
            ConversationViewModel.MORE_SYNC_NOW -> viewModel.syncNow()
            ConversationViewModel.MORE_DIAGNOSTICS -> {
                viewModel.closeOverlay()
                navigateTo({ DiagnosticsScreen(it, focusThreadId = threadId) })
            }
            ConversationViewModel.MORE_RESET_E2EE -> viewModel.resetThreadE2ee()
        }
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        val action = FlipKeyMap.mapKey(keyCode) ?: return super.onKeyDown(keyCode, event)
        return when (viewModel.overlay.value) {
            ConversationOverlay.INLINE_T9 -> handleInlineT9Key(action)
            ConversationOverlay.VOICE_RECORDER -> handleVoiceKey(action)
            ConversationOverlay.MORE_MENU -> handleMoreMenuKey(action)
            ConversationOverlay.NONE -> handleTimelineKey(action, keyCode, event)
        }
    }

    private fun handleInlineT9Key(action: FlipAction): Boolean {
        val nowMs = System.currentTimeMillis()
        return when (action) {
            is FlipAction.Digit -> {
                viewModel.updateComposer { it.onDigit(action.digit, nowMs) }
                true
            }
            FlipAction.Pound -> {
                viewModel.updateComposer { it.onCycleMode() }
                true
            }
            FlipAction.Clear -> {
                viewModel.updateComposer { it.onBackspace() }
                true
            }
            FlipAction.Left -> {
                viewModel.updateComposer { it.onMoveLeft() }
                true
            }
            FlipAction.Right -> {
                viewModel.updateComposer { it.onMoveRight() }
                true
            }
            FlipAction.Up -> {
                viewModel.updateComposer { it.onMoveUp() }
                true
            }
            FlipAction.Down -> {
                viewModel.updateComposer { it.onMoveDown() }
                true
            }
            FlipAction.Select -> {
                val cur = viewModel.composerState.value
                if (cur.quickReplyMode) {
                    val picked = cur.applyQuickReply(cur.quickReplyIndex)
                    viewModel.sendText(picked.finalText())
                } else {
                    val text = cur.finalText()
                    if (text.isNotEmpty()) viewModel.sendText(text)
                }
                true
            }
            FlipAction.SoftLeft -> {
                val text = viewModel.composerState.value.finalText()
                if (text.isNotEmpty()) viewModel.sendText(text)
                true
            }
            FlipAction.SoftRight, FlipAction.Back -> {
                viewModel.closeOverlay()
                true
            }
        }
    }

    private fun handleVoiceKey(action: FlipAction): Boolean = when (action) {
        FlipAction.Select, FlipAction.SoftLeft -> {
            finishAndSendVoice()
            true
        }
        FlipAction.SoftRight, FlipAction.Back -> {
            cancelVoiceRecording()
            true
        }
        else -> true
    }

    private fun handleMoreMenuKey(action: FlipAction): Boolean = when (action) {
        FlipAction.Up -> {
            viewModel.moveMoreFocus(-1)
            true
        }
        FlipAction.Down -> {
            viewModel.moveMoreFocus(1)
            true
        }
        FlipAction.Select, FlipAction.SoftLeft -> {
            executeMoreAction(viewModel.moreFocusIndex.value)
            true
        }
        FlipAction.SoftRight, FlipAction.Back -> {
            viewModel.closeOverlay()
            true
        }
        is FlipAction.Digit -> {
            val idx = action.digit - '1'
            if (idx in 0 until ConversationViewModel.MORE_ITEM_COUNT) {
                executeMoreAction(idx)
                true
            } else {
                false
            }
        }
        else -> true
    }

    private fun handleTimelineKey(action: FlipAction, keyCode: Int, event: KeyEvent): Boolean = when (action) {
        FlipAction.Up -> {
            viewModel.moveMessageFocus(-1)
            true
        }
        FlipAction.Down -> {
            viewModel.moveMessageFocus(1)
            true
        }
        FlipAction.SoftLeft -> {
            startVoiceRecording()
            true
        }
        FlipAction.Select -> {
            val audioAtt = viewModel.focusedAudioAttachment()
            val pendingPhoto = viewModel.focusedUndownloadedPhotoAttachment()
            when {
                audioAtt != null -> togglePlayVoiceAttachment(audioAtt)
                pendingPhoto != null -> viewModel.downloadAttachment(pendingPhoto.id)
                else -> triggerSmartReply()
            }
            true
        }
        FlipAction.SoftRight -> {
            viewModel.openMoreMenu()
            true
        }
        is FlipAction.Digit -> {
            // Instant numeric keypress launches InlineT9Composer with that digit!
            viewModel.openInlineT9(initialDigit = action.digit)
            true
        }
        else -> super.onKeyDown(keyCode, event)
    }

    @Composable
    override fun Content() {
        val themeColors by LightThemeController.colors.collectAsState()
        val summary by viewModel.summary.collectAsState()
        val messages by viewModel.messages.collectAsState()
        val attachmentsByMsg by viewModel.attachmentsByMsg.collectAsState()
        val participantsByUri by viewModel.participantsByUri.collectAsState()
        val typingMap by viewModel.typingByThread.collectAsState()
        val focusedMsgIdx by viewModel.focusedMsgIndex.collectAsState()
        val overlay by viewModel.overlay.collectAsState()
        val moreFocus by viewModel.moreFocusIndex.collectAsState()
        val composerState by viewModel.composerState.collectAsState()
        val playingAttId by viewModel.playingAttachmentId.collectAsState()
        val toast by viewModel.statusToast.collectAsState()

        val listState = rememberLazyListState()
        LaunchedEffect(focusedMsgIdx, messages.size) {
            if (messages.isNotEmpty()) {
                val target = focusedMsgIdx.coerceIn(0, messages.lastIndex)
                listState.animateScrollToItem(target)
            }
        }

        val headerTitle = summary?.title ?: "Conversation"
        val isProductionE2e = summary?.mlsTier == MlsEngineTier.AUDITED_NATIVE_RUST.name
        val e2eBadge = when {
            isProductionE2e -> "[E2E]"
            summary?.mlsGroupId != null -> "[MLS-LAB]"
            else -> "LAB"
        }
        val typingSender = typingMap[threadId]
        val headerSubtitle = when {
            typingSender != null -> "typing..."
            summary?.mlsEpoch != null -> "Epoch ${summary!!.mlsEpoch}"
            else -> null
        }

        LightTheme(colors = themeColors) {
            val colors = LightThemeTokens.colors
            val metrics = rememberFlipMetrics()
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(colors.background),
            ) {
                FlipScreenHeader(
                    title = headerTitle,
                    subtitle = headerSubtitle,
                    badge = e2eBadge,
                    badgeInverted = isProductionE2e,
                    onBackClick = { goBack() },
                )

                if (!toast.isNullOrBlank()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(colors.content)
                            .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 3.dp),
                    ) {
                        FlipText(
                            text = toast!!,
                            role = FlipTextRole.Meta,
                            color = colors.background,
                            monospace = true,
                            maxLines = 1,
                        )
                    }
                }

                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentPadding = PaddingValues(
                        horizontal = metrics.headerPadHorizontalDp.dp,
                        vertical = metrics.listSpacingDp.dp,
                    ),
                    verticalArrangement = Arrangement.spacedBy(metrics.listSpacingDp.dp),
                ) {
                    if (messages.isEmpty()) {
                        item(key = "empty_msgs") {
                            EmptyStateBanner(
                                title = "No messages yet",
                                subtitle = "Press REPLY (or digits 2-9) to send an encrypted RCS message.",
                            )
                        }
                    } else {
                        itemsIndexed(messages, key = { _, m -> m.id }) { index, msg ->
                            val isFocused = overlay == ConversationOverlay.NONE && index == focusedMsgIdx
                            val isOut = msg.direction == MessageDirection.OUT
                            val senderLabel = if (isOut) {
                                "You"
                            } else {
                                participantsByUri[msg.senderSipUri]?.displayName
                                    ?: msg.senderSipUri.removePrefix("sip:").substringBefore('@')
                            }
                            val attachments = attachmentsByMsg[msg.id].orEmpty()
                            MessageRowCard(
                                message = msg,
                                senderLabel = senderLabel,
                                attachments = attachments,
                                focused = isFocused,
                                playingAttachmentId = playingAttId,
                                onClick = {
                                    viewModel.setMessageFocus(index)
                                    val audio = attachments.firstOrNull {
                                        it.mimeType.startsWith("audio/", ignoreCase = true)
                                    }
                                    if (audio != null) {
                                        togglePlayVoiceAttachment(audio)
                                    }
                                },
                                onDownloadAttachment = { viewModel.downloadAttachment(it) },
                            )
                        }
                    }
                }

                when (overlay) {
                    ConversationOverlay.INLINE_T9 -> {
                        InlineT9Composer(
                            state = composerState,
                            onCommitTimeout = { viewModel.updateComposer { it.commitPending() } },
                            onQuickReplyPick = { idx ->
                                val picked = composerState.applyQuickReply(idx)
                                viewModel.sendText(picked.finalText())
                            },
                            onSend = { viewModel.sendText(composerState.finalText()) },
                            onCancel = { viewModel.closeOverlay() },
                        )
                    }

                    ConversationOverlay.VOICE_RECORDER -> {
                        VoiceRecorderOverlay(
                            controller = voiceRecorder,
                            onSend = { finishAndSendVoice() },
                            onCancel = { cancelVoiceRecording() },
                        )
                    }

                    ConversationOverlay.MORE_MENU -> {
                        MoreActionsOverlay(
                            focusedIndex = moreFocus,
                            onSelect = { executeMoreAction(it) },
                            onCancel = { viewModel.closeOverlay() },
                        )
                    }

                    ConversationOverlay.NONE -> {
                        val focusedAudio = viewModel.focusedAudioAttachment()
                        val focusedPendingPhoto = viewModel.focusedUndownloadedPhotoAttachment()
                        val centerLabel = when {
                            focusedAudio != null && playingAttId == focusedAudio.id -> "STOP"
                            focusedAudio != null -> "PLAY"
                            focusedPendingPhoto != null -> "FETCH"
                            else -> "REPLY"
                        }
                        SoftKeyBar(
                            left = "VOICE",
                            center = centerLabel,
                            right = "MORE",
                            onLeftClick = { startVoiceRecording() },
                            onCenterClick = {
                                when {
                                    focusedAudio != null -> togglePlayVoiceAttachment(focusedAudio)
                                    focusedPendingPhoto != null -> viewModel.downloadAttachment(focusedPendingPhoto.id)
                                    else -> triggerSmartReply()
                                }
                            },
                            onRightClick = { viewModel.openMoreMenu() },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun MessageRowCard(
    message: MessageEntity,
    senderLabel: String,
    attachments: List<AttachmentEntity>,
    focused: Boolean,
    playingAttachmentId: String?,
    onClick: () -> Unit,
    onDownloadAttachment: (String) -> Unit,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    val isOut = message.direction == MessageDirection.OUT
    val bg = if (focused) colors.content else colors.background
    val fg = if (focused) colors.background else colors.content
    val metaFg = if (focused) colors.background else colors.contentSecondary

    val glyph = if (isOut) deliveryGlyph(message.deliveryState) else ""
    val metaRight = buildString {
        if (message.isEncrypted) append("E ")
        append(formatShortTime(message.sentAtMs))
        if (glyph.isNotEmpty()) append(' ').append(glyph)
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(bg)
            .border(
                width = if (focused) 2.dp else 1.dp,
                color = if (focused || isOut) colors.content else colors.contentSecondary,
            )
            .lightClickable(onClick = onClick)
            .padding(
                horizontal = metrics.rowPadHorizontalDp.dp,
                vertical = metrics.rowPadVerticalDp.dp,
            ),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FlipText(
                text = if (focused) "> $senderLabel" else senderLabel,
                role = FlipTextRole.Meta,
                color = metaFg,
                bold = focused || isOut,
                maxLines = 1,
            )
            FlipText(
                text = metaRight,
                role = FlipTextRole.Meta,
                color = metaFg,
                monospace = true,
                maxLines = 1,
            )
        }

        if (message.bodyText.isNotBlank()) {
            FlipText(
                text = message.bodyText,
                role = FlipTextRole.Body,
                color = fg,
            )
        }

        for (att in attachments) {
            if (att.mimeType.startsWith("image/", ignoreCase = true)) {
                ReceivedPhotoPreview(
                    attachment = att,
                    fg = fg,
                    onDownload = { onDownloadAttachment(att.id) },
                )
            } else if (att.mimeType.startsWith("audio/", ignoreCase = true)) {
                val isPlaying = playingAttachmentId == att.id
                val statusLabel = when {
                    att.localRelPath == null && att.transferState == AttachmentTransferState.DOWNLOADING -> "DOWNLOADING..."
                    att.localRelPath == null -> "OK: DOWNLOAD VOICE"
                    isPlaying -> "■ PLAYING ${formatDurationMmSs(att.durationMs ?: 0L)}"
                    else -> "▶ PLAY ${formatDurationMmSs(att.durationMs ?: 0L)}"
                }
                FlipText(
                    text = statusLabel,
                    role = FlipTextRole.Meta,
                    color = fg,
                    monospace = true,
                    bold = true,
                )
            }
        }
    }
}

/**
 * Decodes received image attachments strictly from private `filesDir/media/` using
 * `android.graphics.BitmapFactory.decodeFile(...)` with two-pass `inJustDecodeBounds = true`
 * + power-of-2 `inSampleSize` capping max edge `<= 1080px` on `Dispatchers.IO`.
 *
 * NEVER uses `LightMedia` for received attachments.
 */
@Composable
private fun ReceivedPhotoPreview(
    attachment: AttachmentEntity,
    fg: androidx.compose.ui.graphics.Color,
    onDownload: () -> Unit,
) {
    val relPath = attachment.localRelPath
    var decoded by remember(relPath) { mutableStateOf<ImageBitmap?>(null) }

    LaunchedEffect(relPath) {
        if (relPath == null) {
            decoded = null
            return@LaunchedEffect
        }
        decoded = withContext(Dispatchers.IO) {
            val file = RcsRuntime.resolveMediaFile(relPath) ?: return@withContext null
            decodeSampledBitmapFromFile(file, ConversationViewModel.MAX_DECODED_IMAGE_EDGE_PX)
        }
    }

    val bmp = decoded
    if (bmp != null) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(120.dp)
                .border(1.dp, fg),
            contentAlignment = Alignment.Center,
        ) {
            Image(
                bitmap = bmp,
                contentDescription = attachment.fileName,
                contentScale = ContentScale.Fit,
                modifier = Modifier.fillMaxSize(),
            )
        }
    } else if (relPath == null) {
        FlipText(
            text = "[Photo: ${attachment.fileName} · Tap to fetch]",
            role = FlipTextRole.Meta,
            color = fg,
            monospace = true,
            modifier = Modifier.lightClickable(onClick = onDownload),
        )
    }
}

@Composable
private fun MoreActionsOverlay(
    focusedIndex: Int,
    onSelect: (Int) -> Unit,
    onCancel: () -> Unit,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    val items = listOf(
        "1. Attach Photo" to "Pick & encrypt gallery photo",
        "2. Sync Now" to "Drain mailbox & KDS welcomes",
        "3. Safety Number / Diagnostics" to "Verify MLS SAS + QR & status",
        "4. Reset E2EE" to "Reset local MLS epoch state",
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(colors.background)
            .border(2.dp, colors.content),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.content)
                .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 4.dp),
        ) {
            FlipText(
                text = "THREAD ACTIONS",
                role = FlipTextRole.Meta,
                color = colors.background,
                monospace = true,
                bold = true,
            )
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            items.forEachIndexed { idx, (title, sub) ->
                FocusRow(
                    title = title,
                    subtitle = sub,
                    focused = focusedIndex == idx,
                    onClick = { onSelect(idx) },
                )
            }
        }

        Spacer(modifier = Modifier.height(2.dp))

        SoftKeyBar(
            left = "",
            center = "SELECT",
            right = "CLOSE",
            onCenterClick = { onSelect(focusedIndex) },
            onRightClick = onCancel,
        )
    }
}

internal fun deliveryGlyph(deliveryState: String): String = when (deliveryState) {
    DeliveryState.QUEUED -> "..."
    DeliveryState.SENT -> "v"
    DeliveryState.DELIVERED -> "vv"
    DeliveryState.READ -> "R"
    DeliveryState.FAILED -> "!"
    else -> ""
}

internal fun decodeSampledBitmapFromFile(file: File, maxEdgePx: Int): ImageBitmap? {
    if (!file.isFile) return null
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeFile(file.absolutePath, bounds)
    val w = bounds.outWidth
    val h = bounds.outHeight
    if (w <= 0 || h <= 0) return null

    var sample = 1
    while (w / sample > maxEdgePx || h / sample > maxEdgePx) {
        sample *= 2
    }
    val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
    val bitmap = BitmapFactory.decodeFile(file.absolutePath, decodeOpts) ?: return null
    return bitmap.asImageBitmap()
}
