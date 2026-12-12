package io.lightrcs.ui

import android.view.KeyEvent
import androidx.annotation.Keep
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.thelightphone.sdk.InitialScreen
import com.thelightphone.sdk.LightScreen
import com.thelightphone.sdk.LightViewModel
import com.thelightphone.sdk.SealedLightActivity
import com.thelightphone.sdk.SealedLightContext
import com.thelightphone.sdk.SimpleLightScreen
import com.thelightphone.sdk.ui.LightTheme
import com.thelightphone.sdk.ui.LightThemeController
import com.thelightphone.sdk.ui.LightThemeTokens
import com.thelightphone.sdk.ui.lightClickable
import io.lightrcs.RcsRuntime
import io.lightrcs.data.ThreadSummaryView
import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.transport.TransportState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

@Keep
class ThreadListViewModel(
    private val lightContext: SealedLightContext,
) : LightViewModel<Unit>() {

    val threads: StateFlow<List<ThreadSummaryView>> = RcsRuntime.threads
    val provisioningMode: StateFlow<ProvisioningMode> = RcsRuntime.provisioningMode
    val transportState: StateFlow<TransportState> = RcsRuntime.transportState
    val isSyncing: StateFlow<Boolean> = RcsRuntime.isSyncing

    private val _t9Digits = MutableStateFlow("")
    val t9Digits: StateFlow<String> = _t9Digits.asStateFlow()

    private val _unreadOnly = MutableStateFlow(false)
    val unreadOnly: StateFlow<Boolean> = _unreadOnly.asStateFlow()

    private val _focusedIndex = MutableStateFlow(0)
    val focusedIndex: StateFlow<Int> = _focusedIndex.asStateFlow()

    override fun onScreenShow(screen: SimpleLightScreen<Unit>) {
        super.onScreenShow(screen)
        RcsRuntime.attachFromScreen(lightContext)
    }

    override fun onAppPause() {
        super.onAppPause()
        RcsRuntime.onAppPause()
    }

    override fun onBackPressed(): Boolean {
        if (_t9Digits.value.isNotEmpty()) {
            _t9Digits.value = ""
            _focusedIndex.value = 0
            return true
        }
        if (_unreadOnly.value) {
            _unreadOnly.value = false
            _focusedIndex.value = 0
            return true
        }
        return false
    }

    fun filteredThreads(): List<ThreadSummaryView> =
        filterThreads(threads.value, _t9Digits.value, _unreadOnly.value)

    fun moveFocus(delta: Int) {
        val count = filteredThreads().size
        _focusedIndex.update { FlipKeyMap.wrapIndex(it, delta, count) }
    }

    fun setFocus(index: Int) {
        val count = filteredThreads().size
        _focusedIndex.value = if (count <= 0) 0 else index.coerceIn(0, count - 1)
    }

    fun appendT9Digit(digit: Char) {
        _t9Digits.update { cur -> if (cur.length < 16) cur + digit else cur }
        _focusedIndex.value = 0
    }

    fun removeLastT9Digit() {
        _t9Digits.update { cur -> if (cur.isNotEmpty()) cur.dropLast(1) else cur }
        _focusedIndex.value = 0
    }

    fun clearT9() {
        _t9Digits.value = ""
        _focusedIndex.value = 0
    }

    fun toggleUnreadOnly() {
        _unreadOnly.update { !it }
        _focusedIndex.value = 0
    }

    companion object {
        internal fun filterThreads(
            all: List<ThreadSummaryView>,
            t9Digits: String,
            unreadOnly: Boolean,
        ): List<ThreadSummaryView> {
            val base = if (unreadOnly) all.filter { it.unreadCount > 0 } else all
            if (t9Digits.isEmpty()) return base
            return base.filter { summary ->
                T9Matcher.matchesPrefix(summary.title, t9Digits) ||
                    T9Matcher.matchesPrefix(summary.lastMessagePreview, t9Digits)
            }
        }
    }
}

/**
 * `@InitialScreen` conversation list for LightRCS.
 *
 * 100% D-pad + T9 navigable:
 * - `0`–`9`: live T9 filter over [ThreadSummaryView]
 * - `*` / `DEL`: remove last T9 digit
 * - `#`: toggle unread-only filter
 * - `DPAD_UP` / `DOWN`: wrap-around focus navigation
 * - `SOFT_LEFT`: `NEW` (`NewChatScreen`)
 * - `CENTER`: `OPEN` (`ConversationScreen`)
 * - `SOFT_RIGHT`: `MENU` (`DiagnosticsScreen`)
 */
@Keep
@InitialScreen
class ThreadListScreen(
    sealedActivity: SealedLightActivity,
) : LightScreen<Unit, ThreadListViewModel>(sealedActivity) {

    override val viewModelClass: Class<ThreadListViewModel>
        get() = ThreadListViewModel::class.java

    override fun createViewModel(): ThreadListViewModel = ThreadListViewModel(lightContext)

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
                openFocusedOrNew()
                true
            }
            FlipAction.SoftLeft -> {
                navigateTo({ NewChatScreen(it) })
                true
            }
            FlipAction.SoftRight -> {
                navigateTo({ DiagnosticsScreen(it) })
                true
            }
            is FlipAction.Digit -> {
                viewModel.appendT9Digit(action.digit)
                true
            }
            FlipAction.Clear -> {
                viewModel.removeLastT9Digit()
                true
            }
            FlipAction.Pound -> {
                viewModel.toggleUnreadOnly()
                true
            }
            else -> super.onKeyDown(keyCode, event)
        }
    }

    private fun openFocusedOrNew() {
        val list = viewModel.filteredThreads()
        val idx = viewModel.focusedIndex.value.coerceIn(0, (list.size - 1).coerceAtLeast(0))
        val target = list.getOrNull(idx)
        if (target != null) {
            navigateTo({ ConversationScreen(it, target.id) })
        } else {
            navigateTo({ NewChatScreen(it) })
        }
    }

    @Composable
    override fun Content() {
        val themeColors by LightThemeController.colors.collectAsState()
        val allThreads by viewModel.threads.collectAsState()
        val mode by viewModel.provisioningMode.collectAsState()
        val transportState by viewModel.transportState.collectAsState()
        val isSyncing by viewModel.isSyncing.collectAsState()
        val t9Digits by viewModel.t9Digits.collectAsState()
        val unreadOnly by viewModel.unreadOnly.collectAsState()
        val focusedIndex by viewModel.focusedIndex.collectAsState()

        val filtered = ThreadListViewModel.filterThreads(allThreads, t9Digits, unreadOnly)
        val clampedFocus = if (filtered.isEmpty()) 0 else focusedIndex.coerceIn(0, filtered.lastIndex)

        val listState = rememberLazyListState()
        LaunchedEffect(clampedFocus, filtered.size) {
            if (filtered.isNotEmpty()) {
                listState.animateScrollToItem(clampedFocus)
            }
        }

        val modeTag = if (mode == ProvisioningMode.DOCKER_LAB) "LAB" else "IMS"
        val statusBadge = when {
            isSyncing -> "SYNC"
            transportState == TransportState.REGISTERED -> "OK"
            transportState == TransportState.CONNECTING -> "CONN"
            transportState == TransportState.DEGRADED -> "DEGR"
            transportState == TransportState.AUTH_FAILED -> "AUTH"
            transportState == TransportState.UNSUPPORTED -> "UNSUP"
            else -> "OFF"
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
                    title = "MESSAGES [$modeTag]",
                    badge = statusBadge,
                    badgeInverted = transportState == TransportState.REGISTERED || isSyncing,
                )

                if (t9Digits.isNotEmpty() || unreadOnly) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(
                                horizontal = metrics.headerPadHorizontalDp.dp,
                                vertical = 3.dp,
                            )
                            .border(1.dp, colors.content)
                            .padding(horizontal = 6.dp, vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        val filterDesc = buildString {
                            if (t9Digits.isNotEmpty()) append(T9Matcher.formatHint(t9Digits))
                            if (unreadOnly) {
                                if (isNotEmpty()) append(" · ")
                                append("UNREAD")
                            }
                        }
                        FlipText(
                            text = filterDesc,
                            role = FlipTextRole.Meta,
                            color = colors.content,
                            monospace = true,
                            maxLines = 1,
                        )
                        FlipText(
                            text = "[* CLR]",
                            role = FlipTextRole.Meta,
                            color = colors.contentSecondary,
                            monospace = true,
                            modifier = Modifier.lightClickable {
                                if (t9Digits.isNotEmpty()) viewModel.clearT9() else viewModel.toggleUnreadOnly()
                            },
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
                    if (filtered.isEmpty()) {
                        item(key = "empty_threads") {
                            EmptyStateBanner(
                                title = if (t9Digits.isNotEmpty() || unreadOnly) {
                                    "No matching threads"
                                } else {
                                    "No RCS conversations yet"
                                },
                                subtitle = if (t9Digits.isNotEmpty() || unreadOnly) {
                                    "Press * to clear T9 or # to show all."
                                } else {
                                    "Press NEW to start a chat or MENU to import lab config."
                                },
                            )
                        }
                    } else {
                        itemsIndexed(filtered, key = { _, item -> item.id }) { index, thread ->
                            val prefix = if (thread.isGroup) "[G] " else ""
                            val timeStr = formatShortTime(thread.lastTimestampMs)
                            val trailing = if (thread.unreadCount > 0) {
                                "(${thread.unreadCount}) $timeStr".trim()
                            } else {
                                timeStr
                            }
                            FocusRow(
                                title = "$prefix${thread.title}",
                                subtitle = thread.lastMessagePreview.ifBlank { "No messages yet" },
                                trailing = trailing,
                                focused = index == clampedFocus,
                                onClick = {
                                    viewModel.setFocus(index)
                                    navigateTo({ ConversationScreen(it, thread.id) })
                                },
                            )
                        }
                    }
                }

                SoftKeyBar(
                    left = "NEW",
                    center = if (filtered.isNotEmpty()) "OPEN" else "NEW",
                    right = "MENU",
                    onLeftClick = { navigateTo({ NewChatScreen(it) }) },
                    onCenterClick = { openFocusedOrNew() },
                    onRightClick = { navigateTo({ DiagnosticsScreen(it) }) },
                )
            }
        }
    }
}
