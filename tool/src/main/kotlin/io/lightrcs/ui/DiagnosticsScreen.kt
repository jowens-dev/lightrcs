package io.lightrcs.ui

import android.graphics.Bitmap
import android.view.KeyEvent
import androidx.annotation.Keep
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewModelScope
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.thelightphone.sdk.LightScreen
import com.thelightphone.sdk.LightViewModel
import com.thelightphone.sdk.SealedLightActivity
import com.thelightphone.sdk.SealedLightContext
import com.thelightphone.sdk.SimpleLightScreen
import com.thelightphone.sdk.shared.LightServerPushCredentials
import com.thelightphone.sdk.ui.LightTheme
import com.thelightphone.sdk.ui.LightThemeController
import com.thelightphone.sdk.ui.LightThemeTokens
import com.thelightphone.sdk.ui.lightClickable
import io.lightrcs.RcsRuntime
import io.lightrcs.data.LabToolConfig
import io.lightrcs.mls.MlsEngineTier
import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.provisioning.RcsProvisioningConfig
import io.lightrcs.transport.TransportState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Pure-Kotlin unified D-pad index layout for [DiagnosticsScreen] so every telemetry card,
 * the optional 60-digit Safety Number + QR card, AND every action row are reachable via
 * `DPAD_UP` / `DPAD_DOWN` starting at index `0` on non-touch `480×640` Light Flip displays.
 */
object DiagnosticsNavigation {
    const val IDX_CARD_TRANSPORT: Int = 0
    const val IDX_CARD_PUSH: Int = 1
    const val IDX_CARD_MLS: Int = 2
    const val IDX_CARD_SAFETY: Int = 3
    const val STATIC_BASE_CARD_COUNT: Int = 3

    fun staticCardCount(hasSafetyNumber: Boolean): Int =
        STATIC_BASE_CARD_COUNT + if (hasSafetyNumber) 1 else 0

    fun actionCount(hasActiveGroup: Boolean): Int =
        if (hasActiveGroup) 5 else 4

    fun totalItemCount(hasSafetyNumber: Boolean, hasActiveGroup: Boolean): Int =
        staticCardCount(hasSafetyNumber) + actionCount(hasActiveGroup)

    /**
     * Maps a unified list [focusedItemIndex] (`0 until totalItemCount`) to a 0-based action index,
     * or returns `null` when focused on a static telemetry / Safety Number QR card.
     */
    fun actionIndexFor(
        focusedItemIndex: Int,
        hasSafetyNumber: Boolean,
        hasActiveGroup: Boolean,
    ): Int? {
        val firstAction = staticCardCount(hasSafetyNumber)
        val idx = focusedItemIndex - firstAction
        return if (idx in 0 until actionCount(hasActiveGroup)) idx else null
    }
}

@Keep
class DiagnosticsViewModel(
    private val lightContext: SealedLightContext,
    private val focusThreadId: String?,
) : LightViewModel<Unit>() {

    val provisioningMode: StateFlow<ProvisioningMode> = RcsRuntime.provisioningMode
    val transportState: StateFlow<TransportState> = RcsRuntime.transportState
    val provisioningConfig: StateFlow<RcsProvisioningConfig?> = RcsRuntime.provisioningConfig
    val labConfig: StateFlow<LabToolConfig?> = RcsRuntime.labConfig
    val pushCredentials: StateFlow<LightServerPushCredentials?> = RcsRuntime.pushCredentials
    val pushRegisteredAtMs: StateFlow<Long?> = RcsRuntime.pushRegisteredAtMs
    val isBootstrapWarm: StateFlow<Boolean> = RcsRuntime.isBootstrapWarm
    val isSyncing: StateFlow<Boolean> = RcsRuntime.isSyncing
    val lastSyncAtMs: StateFlow<Long?> = RcsRuntime.lastSyncAtMs
    val lastStatusMessage: StateFlow<String?> = RcsRuntime.lastStatusMessage
    val mlsTier: MlsEngineTier = RcsRuntime.mlsTier

    private val _safetyNumber = MutableStateFlow<String?>(null)
    val safetyNumber: StateFlow<String?> = _safetyNumber.asStateFlow()

    private val _safetyQr = MutableStateFlow<ImageBitmap?>(null)
    val safetyQr: StateFlow<ImageBitmap?> = _safetyQr.asStateFlow()

    private val _activeGroupId = MutableStateFlow<ByteArray?>(null)
    val activeGroupId: StateFlow<ByteArray?> = _activeGroupId.asStateFlow()

    private val _focusedIndex = MutableStateFlow(0)
    val focusedIndex: StateFlow<Int> = _focusedIndex.asStateFlow()

    private val _actionBanner = MutableStateFlow<String?>(null)
    val actionBanner: StateFlow<String?> = _actionBanner.asStateFlow()

    override fun onScreenShow(screen: SimpleLightScreen<Unit>) {
        super.onScreenShow(screen)
        refreshSafetyNumber()
    }

    fun totalItemCount(): Int = DiagnosticsNavigation.totalItemCount(
        hasSafetyNumber = _safetyNumber.value != null,
        hasActiveGroup = _activeGroupId.value != null,
    )

    fun moveFocus(delta: Int) {
        _focusedIndex.update { FlipKeyMap.wrapIndex(it, delta, totalItemCount()) }
    }

    fun setFocus(index: Int) {
        _focusedIndex.value = index.coerceIn(0, (totalItemCount() - 1).coerceAtLeast(0))
    }

    fun activateFocusedItem() {
        val actionIdx = DiagnosticsNavigation.actionIndexFor(
            focusedItemIndex = _focusedIndex.value,
            hasSafetyNumber = _safetyNumber.value != null,
            hasActiveGroup = _activeGroupId.value != null,
        )
        if (actionIdx != null) {
            executeAction(actionIdx)
        } else {
            // Pressing CENTER on an info/QR card advances down to the next item cleanly.
            moveFocus(1)
        }
    }

    fun executeAction(index: Int) {
        when (index) {
            0 -> triggerSyncNow()
            1 -> importLabConfig()
            2 -> toggleProvisioningMode()
            3 -> refreshSafetyNumber()
            4 -> resetActiveE2ee()
        }
    }

    fun triggerSyncNow() {
        viewModelScope.launch {
            _actionBanner.value = "Syncing mailbox & KDS..."
            val count = RcsRuntime.syncMailboxNow(triggeredByBackground = false)
            _actionBanner.value = "Sync complete ($count new)"
            refreshSafetyNumber()
        }
    }

    fun importLabConfig() {
        viewModelScope.launch {
            _actionBanner.value = "Importing Tool Manager config..."
            val result = RcsRuntime.importLabConfigFromContext(lightContext)
            _actionBanner.value = result.fold(
                onSuccess = { cfg ->
                    if (cfg != null) "Imported ${cfg.msisdnE164}" else "No lightrcs_config.json found"
                },
                onFailure = { err -> err.message ?: "Config import failed" },
            )
            refreshSafetyNumber()
        }
    }

    fun toggleProvisioningMode() {
        viewModelScope.launch {
            val next = if (provisioningMode.value == ProvisioningMode.DOCKER_LAB) {
                ProvisioningMode.LIGHTOS_CARRIER_IMS
            } else {
                ProvisioningMode.DOCKER_LAB
            }
            RcsRuntime.switchProvisioningMode(next)
            _actionBanner.value = "Mode: ${next.name}"
        }
    }

    fun resetActiveE2ee() {
        val groupId = _activeGroupId.value ?: return
        viewModelScope.launch {
            val res = RcsRuntime.resetGroupE2ee(groupId)
            _actionBanner.value = res.fold(
                onSuccess = { "MLS group state reset" },
                onFailure = { err -> err.message ?: "Reset failed" },
            )
            refreshSafetyNumber()
        }
    }

    fun refreshSafetyNumber() {
        viewModelScope.launch {
            val gid = RcsRuntime.getGroupIdForThread(focusThreadId)
            _activeGroupId.value = gid
            if (gid == null) {
                _safetyNumber.value = null
                _safetyQr.value = null
                return@launch
            }
            val res = RcsRuntime.getSafetyNumber(focusThreadId)
            res.onSuccess { number ->
                _safetyNumber.value = number
                _safetyQr.value = generateMonochromeQr("LIGHTRCS:MLS:$number", sizePx = 192)
            }.onFailure {
                _safetyNumber.value = null
                _safetyQr.value = null
            }
        }
    }

    private suspend fun generateMonochromeQr(payload: String, sizePx: Int): ImageBitmap? =
        withContext(Dispatchers.Default) {
            runCatching {
                val hints = mapOf(
                    EncodeHintType.MARGIN to 1,
                )
                val matrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
                val w = matrix.width
                val h = matrix.height
                val pixels = IntArray(w * h)
                for (y in 0 until h) {
                    val rowOffset = y * w
                    for (x in 0 until w) {
                        pixels[rowOffset + x] = if (matrix[x, y]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
                    }
                }
                val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
                bmp.setPixels(pixels, 0, w, 0, 0, w, h)
                bmp.asImageBitmap()
            }.getOrNull()
        }
}

/**
 * Diagnostics, provisioning controls, UnifiedPush health, and MLS 60-digit Safety Number + QR.
 */
@Keep
class DiagnosticsScreen(
    sealedActivity: SealedLightActivity,
    private val focusThreadId: String? = null,
) : LightScreen<Unit, DiagnosticsViewModel>(sealedActivity) {

    override val viewModelClass: Class<DiagnosticsViewModel>
        get() = DiagnosticsViewModel::class.java

    override fun createViewModel(): DiagnosticsViewModel =
        DiagnosticsViewModel(lightContext, focusThreadId)

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        val action = FlipKeyMap.mapKey(keyCode) ?: return super.onKeyDown(keyCode, event)
        return when (action) {
            FlipAction.Up -> {
                viewModel.moveFocus(-1)
                true
            }
            FlipAction.Down -> {
                viewModel.moveFocus(1)
                true
            }
            FlipAction.Select -> {
                viewModel.activateFocusedItem()
                true
            }
            FlipAction.SoftLeft -> {
                viewModel.triggerSyncNow()
                true
            }
            FlipAction.SoftRight, FlipAction.Back -> {
                goBack()
                true
            }
            else -> super.onKeyDown(keyCode, event)
        }
    }

    @Composable
    override fun Content() {
        val themeColors by LightThemeController.colors.collectAsState()
        val mode by viewModel.provisioningMode.collectAsState()
        val transportState by viewModel.transportState.collectAsState()
        val provCfg by viewModel.provisioningConfig.collectAsState()
        val labCfg by viewModel.labConfig.collectAsState()
        val pushCreds by viewModel.pushCredentials.collectAsState()
        val pushRegMs by viewModel.pushRegisteredAtMs.collectAsState()
        val isWarm by viewModel.isBootstrapWarm.collectAsState()
        val isSyncing by viewModel.isSyncing.collectAsState()
        val lastSyncMs by viewModel.lastSyncAtMs.collectAsState()
        val statusMsg by viewModel.lastStatusMessage.collectAsState()
        val actionBanner by viewModel.actionBanner.collectAsState()
        val safetyNumber by viewModel.safetyNumber.collectAsState()
        val safetyQr by viewModel.safetyQr.collectAsState()
        val activeGroupId by viewModel.activeGroupId.collectAsState()
        val focusedIndex by viewModel.focusedIndex.collectAsState()

        val hasSafety = safetyNumber != null
        val hasGroup = activeGroupId != null
        val firstActionIndex = DiagnosticsNavigation.staticCardCount(hasSafety)
        val totalItems = DiagnosticsNavigation.totalItemCount(hasSafety, hasGroup)
        val clampedFocus = focusedIndex.coerceIn(0, (totalItems - 1).coerceAtLeast(0))
        val focusedActionIdx = DiagnosticsNavigation.actionIndexFor(clampedFocus, hasSafety, hasGroup)

        val listState = rememberLazyListState()
        LaunchedEffect(clampedFocus, totalItems) {
            listState.animateScrollToItem(clampedFocus)
        }

        LightTheme(colors = themeColors) {
            val colors = LightThemeTokens.colors
            val metrics = rememberFlipMetrics()
            val tierBadge = if (viewModel.mlsTier == MlsEngineTier.LAB_EXPERIMENTAL_JVM) {
                "MLS-LAB"
            } else {
                "E2E"
            }

            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(colors.background),
            ) {
                FlipScreenHeader(
                    title = "DIAGNOSTICS",
                    badge = tierBadge,
                    badgeInverted = transportState == TransportState.REGISTERED,
                    onBackClick = { goBack() },
                )

                val banner = actionBanner ?: statusMsg
                if (!banner.isNullOrBlank()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(colors.content)
                            .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 4.dp),
                    ) {
                        FlipText(
                            text = banner,
                            role = FlipTextRole.Meta,
                            color = colors.background,
                            monospace = true,
                            maxLines = 2,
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
                    // 1. Provisioning & Transport Telemetry
                    item(key = "card_transport") {
                        DiagCard(
                            title = "TRANSPORT & PROVISIONING",
                            focused = clampedFocus == DiagnosticsNavigation.IDX_CARD_TRANSPORT,
                            onClick = { viewModel.setFocus(DiagnosticsNavigation.IDX_CARD_TRANSPORT) },
                        ) {
                            DiagLine("Mode", mode.name)
                            DiagLine("SIP/MSRP", transportState.name)
                            DiagLine("MSISDN", provCfg?.msisdnE164 ?: labCfg?.msisdnE164 ?: "Unconfigured")
                            DiagLine(
                                "Proxy",
                                provCfg?.let { "${it.sipProxyHost}:${it.sipProxyPort}" } ?: "—",
                            )
                            DiagLine(
                                "Last Sync",
                                if (isSyncing) "Syncing..." else lastSyncMs?.let(::formatShortTime) ?: "Never",
                            )
                        }
                    }

                    // 2. Push & Bootstrap Lifecycle Telemetry
                    item(key = "card_push") {
                        DiagCard(
                            title = "UNIFIEDPUSH & RUNTIME",
                            focused = clampedFocus == DiagnosticsNavigation.IDX_CARD_PUSH,
                            onClick = { viewModel.setFocus(DiagnosticsNavigation.IDX_CARD_PUSH) },
                        ) {
                            DiagLine(
                                "Bootstrap",
                                if (isWarm) "WARM (App Context)" else "COLD (Pending rcs-bootstrap)",
                            )
                            DiagLine(
                                "SDK Push Reg",
                                pushCreds?.pushRegistrationDate?.let {
                                    formatShortTime(it.toEpochMilliseconds())
                                } ?: "Awaiting distributor",
                            )
                            DiagLine(
                                "Relay Reg",
                                pushRegMs?.let(::formatShortTime) ?: "Not registered",
                            )
                            DiagLine(
                                "Doze Note",
                                if (isWarm) "Warm wakeup ~1-3s" else "Cold v0.4.2: periodic 15m+",
                            )
                        }
                    }

                    // 3. MLS Engine Tier Card
                    item(key = "card_mls") {
                        DiagCard(
                            title = "MLS E2EE ENGINE",
                            focused = clampedFocus == DiagnosticsNavigation.IDX_CARD_MLS,
                            onClick = { viewModel.setFocus(DiagnosticsNavigation.IDX_CARD_MLS) },
                        ) {
                            DiagLine(
                                "Tier",
                                if (viewModel.mlsTier == MlsEngineTier.LAB_EXPERIMENTAL_JVM) {
                                    "LAB_EXPERIMENTAL_JVM [MLS-LAB]"
                                } else {
                                    "AUDITED_NATIVE_RUST [E2E]"
                                },
                            )
                            DiagLine(
                                "Suite",
                                if (viewModel.mlsTier == MlsEngineTier.LAB_EXPERIMENTAL_JVM) {
                                    "0x0001 X25519 (LAB ONLY)"
                                } else {
                                    "0x0002 P-256 + X.509v3"
                                },
                            )
                        }
                    }

                    // 4. Safety Number + ZXing Monochrome QR Card
                    if (safetyNumber != null) {
                        item(key = "card_safety") {
                            DiagCard(
                                title = "60-DIGIT SAFETY NUMBER",
                                focused = clampedFocus == DiagnosticsNavigation.IDX_CARD_SAFETY,
                                onClick = { viewModel.setFocus(DiagnosticsNavigation.IDX_CARD_SAFETY) },
                            ) {
                                FlipText(
                                    text = formatSafetyNumberBlocks(safetyNumber!!),
                                    role = FlipTextRole.Meta,
                                    color = colors.content,
                                    monospace = true,
                                    align = TextAlign.Center,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                if (safetyQr != null) {
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Box(
                                        modifier = Modifier.fillMaxWidth(),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .background(androidx.compose.ui.graphics.Color.White)
                                                .border(1.dp, colors.content)
                                                .padding(4.dp),
                                        ) {
                                            Image(
                                                bitmap = safetyQr!!,
                                                contentDescription = "MLS Safety Number QR code",
                                                filterQuality = FilterQuality.None,
                                                modifier = Modifier.size(if (metrics.isCompactFlip) 112.dp else 148.dp),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 5. D-pad Actions
                    item(key = "act_sync") {
                        val rowIdx = firstActionIndex + 0
                        FocusRow(
                            title = "Sync Now",
                            subtitle = "Drain mailbox & KDS welcomes",
                            trailing = if (isSyncing) "..." else "RUN",
                            focused = clampedFocus == rowIdx,
                            onClick = {
                                viewModel.setFocus(rowIdx)
                                viewModel.executeAction(0)
                            },
                        )
                    }

                    item(key = "act_import") {
                        val rowIdx = firstActionIndex + 1
                        FocusRow(
                            title = "Import Lab Config",
                            subtitle = "Load config/lightrcs_config.json (Tool Manager)",
                            trailing = if (labCfg != null) "SET" else "LOAD",
                            focused = clampedFocus == rowIdx,
                            onClick = {
                                viewModel.setFocus(rowIdx)
                                viewModel.executeAction(1)
                            },
                        )
                    }

                    item(key = "act_mode") {
                        val rowIdx = firstActionIndex + 2
                        val otherMode = if (mode == ProvisioningMode.DOCKER_LAB) {
                            "CARRIER IMS"
                        } else {
                            "DOCKER LAB"
                        }
                        FocusRow(
                            title = "Switch to $otherMode",
                            subtitle = "Active: ${mode.name}",
                            trailing = "MODE",
                            focused = clampedFocus == rowIdx,
                            onClick = {
                                viewModel.setFocus(rowIdx)
                                viewModel.executeAction(2)
                            },
                        )
                    }

                    item(key = "act_safety") {
                        val rowIdx = firstActionIndex + 3
                        FocusRow(
                            title = "Refresh Safety Number",
                            subtitle = "Re-export MLS epoch fingerprint + QR",
                            trailing = "QR",
                            focused = clampedFocus == rowIdx,
                            onClick = {
                                viewModel.setFocus(rowIdx)
                                viewModel.executeAction(3)
                            },
                        )
                    }

                    if (activeGroupId != null) {
                        item(key = "act_reset_e2ee") {
                            val rowIdx = firstActionIndex + 4
                            FocusRow(
                                title = "Reset E2EE Group",
                                subtitle = "Clear local MLS epoch state & re-establish",
                                trailing = "RESET",
                                focused = clampedFocus == rowIdx,
                                onClick = {
                                    viewModel.setFocus(rowIdx)
                                    viewModel.executeAction(4)
                                },
                            )
                        }
                    }
                }

                SoftKeyBar(
                    left = "SYNC",
                    center = if (focusedActionIdx != null) "OK" else "NEXT",
                    right = "BACK",
                    onLeftClick = { viewModel.triggerSyncNow() },
                    onCenterClick = { viewModel.activateFocusedItem() },
                    onRightClick = { goBack() },
                )
            }
        }
    }
}

@Composable
private fun DiagCard(
    title: String,
    focused: Boolean = false,
    onClick: () -> Unit = {},
    content: @Composable () -> Unit,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .border(
                width = if (focused) 2.dp else 1.dp,
                color = if (focused) colors.content else colors.contentSecondary,
            )
            .lightClickable(onClick = onClick)
            .padding(
                horizontal = metrics.rowPadHorizontalDp.dp,
                vertical = metrics.rowPadVerticalDp.dp,
            ),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(if (focused) colors.content else colors.background)
                .padding(horizontal = if (focused) 4.dp else 0.dp, vertical = if (focused) 2.dp else 0.dp),
        ) {
            FlipText(
                text = if (focused) "> $title" else title,
                role = FlipTextRole.Meta,
                color = if (focused) colors.background else colors.content,
                monospace = true,
                bold = true,
            )
        }
        content()
    }
}

@Composable
private fun DiagLine(label: String, value: String) {
    val colors = LightThemeTokens.colors
    FlipText(
        text = "$label: $value",
        role = FlipTextRole.Meta,
        color = colors.contentSecondary,
        monospace = true,
        maxLines = 2,
    )
}

internal fun formatSafetyNumberBlocks(rawDigits: String): String {
    val clean = rawDigits.filter { it.isDigit() }
    if (clean.isEmpty()) return rawDigits
    return clean.chunked(5).chunked(4).joinToString("\n") { row -> row.joinToString(" ") }
}
