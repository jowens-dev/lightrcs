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
import androidx.lifecycle.viewModelScope
import com.thelightphone.sdk.LightContacts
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
import io.lightrcs.RecipientInput
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

internal sealed interface NewChatRow {
    data class StartGroup(val recipients: List<RecipientInput>) : NewChatRow
    data class DirectDial(val e164: String) : NewChatRow
    data class ContactRow(val contact: LightContacts.Contact, val selected: Boolean) : NewChatRow
}

@Keep
class NewChatViewModel(
    private val lightContext: SealedLightContext,
) : LightViewModel<Unit>() {

    private val _contacts = MutableStateFlow<List<LightContacts.Contact>>(emptyList())
    val contacts: StateFlow<List<LightContacts.Contact>> = _contacts.asStateFlow()

    private val _t9Digits = MutableStateFlow("")
    val t9Digits: StateFlow<String> = _t9Digits.asStateFlow()

    private val _selectedRecipients = MutableStateFlow<List<RecipientInput>>(emptyList())
    val selectedRecipients: StateFlow<List<RecipientInput>> = _selectedRecipients.asStateFlow()

    private val _focusedIndex = MutableStateFlow(0)
    val focusedIndex: StateFlow<Int> = _focusedIndex.asStateFlow()

    private val _isLoading = MutableStateFlow(true)
    val isLoading: StateFlow<Boolean> = _isLoading.asStateFlow()

    private val _statusBanner = MutableStateFlow<String?>(null)
    val statusBanner: StateFlow<String?> = _statusBanner.asStateFlow()

    private var directoryLoaded = false

    override fun onScreenShow(screen: SimpleLightScreen<Unit>) {
        super.onScreenShow(screen)
        if (!directoryLoaded) {
            directoryLoaded = true
            loadContactsFlatDirectory()
        }
    }

    override fun onBackPressed(): Boolean {
        if (_t9Digits.value.isNotEmpty()) {
            clearT9()
            return true
        }
        return false
    }

    /**
     * Loads the flat contacts directory once via `lightContext.contacts.load(limit = -1)`.
     * Strictly ZERO N+1 `loadDetails` calls on open!
     */
    private fun loadContactsFlatDirectory() {
        viewModelScope.launch {
            _isLoading.value = true
            val res = runCatching { lightContext.contacts.load(limit = -1) }
            _isLoading.value = false
            res.fold(
                onSuccess = { dir ->
                    _contacts.value = dir.contacts
                    _focusedIndex.value = 0
                },
                onFailure = { err ->
                    _contacts.value = emptyList()
                    _statusBanner.value = err.message ?: "Contacts unavailable (type digits to dial)"
                },
            )
        }
    }

    internal fun visibleRows(): List<NewChatRow> = buildVisibleRows(
        allContacts = _contacts.value,
        t9Digits = _t9Digits.value,
        selected = _selectedRecipients.value,
    )

    fun moveFocus(delta: Int) {
        val count = visibleRows().size
        _focusedIndex.update { FlipKeyMap.wrapIndex(it, delta, count) }
    }

    fun setFocus(index: Int) {
        val count = visibleRows().size
        _focusedIndex.value = if (count <= 0) 0 else index.coerceIn(0, count - 1)
    }

    fun appendT9Digit(digit: Char) {
        _t9Digits.update { cur -> if (cur.length < 15) cur + digit else cur }
        _focusedIndex.value = 0
        _statusBanner.value = null
    }

    fun removeLastT9Digit() {
        _t9Digits.update { cur -> if (cur.isNotEmpty()) cur.dropLast(1) else cur }
        _focusedIndex.value = 0
    }

    fun clearT9() {
        _t9Digits.value = ""
        _focusedIndex.value = 0
    }

    /**
     * Toggles group multi-select (`#` key) on the focused row.
     * Resolves phone number lazily via `lightContext.contacts.loadDetails(contact.id)` ONLY
     * for the single selected contact.
     */
    fun toggleFocusedForGroup() {
        val row = visibleRows().getOrNull(_focusedIndex.value) ?: return
        when (row) {
            is NewChatRow.DirectDial -> {
                toggleRecipientInGroup(RecipientInput(displayName = row.e164, phoneE164 = row.e164))
            }
            is NewChatRow.ContactRow -> {
                val existing = _selectedRecipients.value.firstOrNull { it.contactId == row.contact.id }
                if (existing != null) {
                    _selectedRecipients.update { list -> list.filterNot { it.contactId == row.contact.id } }
                    _statusBanner.value = "Removed ${row.contact.name}"
                    return
                }
                viewModelScope.launch {
                    val details = runCatching { lightContext.contacts.loadDetails(row.contact.id) }.getOrNull()
                    val phone = details?.phones?.firstOrNull()?.value
                    if (phone.isNullOrBlank()) {
                        _statusBanner.value = "${row.contact.name} has no phone number"
                    } else {
                        val e164 = formatDigitsAsE164(phone)
                        toggleRecipientInGroup(
                            RecipientInput(
                                displayName = row.contact.name,
                                phoneE164 = e164,
                                contactId = row.contact.id,
                            ),
                        )
                    }
                }
            }
            is NewChatRow.StartGroup -> Unit
        }
    }

    private fun toggleRecipientInGroup(recipient: RecipientInput) {
        _selectedRecipients.update { cur ->
            val exists = cur.any { it.phoneE164 == recipient.phoneE164 }
            if (exists) cur.filterNot { it.phoneE164 == recipient.phoneE164 } else cur + recipient
        }
    }

    /**
     * Activates the focused row (`CENTER`), lazily resolving `loadDetails(contact.id)` only on
     * selection, creates/opens the thread in [RcsRuntime], and invokes [onThreadReady].
     */
    fun activateFocusedRow(onThreadReady: (String) -> Unit) {
        val row = visibleRows().getOrNull(_focusedIndex.value) ?: return
        when (row) {
            is NewChatRow.StartGroup -> startThread(row.recipients, onThreadReady)
            is NewChatRow.DirectDial -> {
                val rec = RecipientInput(displayName = row.e164, phoneE164 = row.e164)
                val list = (_selectedRecipients.value + rec).distinctBy { it.phoneE164 }
                startThread(list, onThreadReady)
            }
            is NewChatRow.ContactRow -> {
                viewModelScope.launch {
                    val details = runCatching { lightContext.contacts.loadDetails(row.contact.id) }.getOrNull()
                    val phone = details?.phones?.firstOrNull()?.value
                    if (phone.isNullOrBlank()) {
                        _statusBanner.value = "${row.contact.name} has no phone number"
                        return@launch
                    }
                    val rec = RecipientInput(
                        displayName = row.contact.name,
                        phoneE164 = formatDigitsAsE164(phone),
                        contactId = row.contact.id,
                    )
                    val list = if (_selectedRecipients.value.isNotEmpty()) {
                        (_selectedRecipients.value + rec).distinctBy { it.phoneE164 }
                    } else {
                        listOf(rec)
                    }
                    startThread(list, onThreadReady)
                }
            }
        }
    }

    fun startSelectedGroupIfAny(onThreadReady: (String) -> Unit) {
        val selected = _selectedRecipients.value
        if (selected.isNotEmpty()) {
            startThread(selected, onThreadReady)
        } else {
            activateFocusedRow(onThreadReady)
        }
    }

    private fun startThread(recipients: List<RecipientInput>, onThreadReady: (String) -> Unit) {
        if (recipients.isEmpty()) return
        viewModelScope.launch {
            _statusBanner.value = "Creating encrypted chat..."
            val res = RcsRuntime.createDirectOrGroupThread(recipients)
            res.fold(
                onSuccess = { threadId ->
                    _statusBanner.value = null
                    onThreadReady(threadId)
                },
                onFailure = { err ->
                    _statusBanner.value = err.message ?: "Failed to create thread"
                },
            )
        }
    }

    companion object {
        internal fun buildVisibleRows(
            allContacts: List<LightContacts.Contact>,
            t9Digits: String,
            selected: List<RecipientInput>,
        ): List<NewChatRow> = buildList {
            if (selected.isNotEmpty()) {
                add(NewChatRow.StartGroup(selected))
            }
            if (t9Digits.length >= 7) {
                add(NewChatRow.DirectDial(formatDigitsAsE164(t9Digits)))
            }
            val selectedIds = selected.mapNotNull { it.contactId }.toSet()
            val matched = if (t9Digits.isEmpty()) {
                allContacts
            } else {
                allContacts.filter { T9Matcher.matchesPrefix(it.name, t9Digits) }
            }
            for (c in matched) {
                add(NewChatRow.ContactRow(contact = c, selected = c.id in selectedIds))
            }
        }

        internal fun formatDigitsAsE164(raw: String): String {
            val digits = raw.filter { it.isDigit() }
            return when {
                raw.trim().startsWith("+") && digits.isNotEmpty() -> "+$digits"
                digits.length == 10 -> "+1$digits"
                digits.length == 11 && digits.startsWith("1") -> "+$digits"
                else -> "+$digits"
            }
        }
    }
}

/**
 * Contact picker & MLS group creator with single-cursor flat directory load, live T9 filtering,
 * lazy `loadDetails(contact.id)` on selection, `#` multi-select, and direct E.164 dialing.
 */
@Keep
class NewChatScreen(
    sealedActivity: SealedLightActivity,
) : LightScreen<Unit, NewChatViewModel>(sealedActivity) {

    override val viewModelClass: Class<NewChatViewModel>
        get() = NewChatViewModel::class.java

    override fun createViewModel(): NewChatViewModel = NewChatViewModel(lightContext)

    private fun openCreatedThread(threadId: String) {
        navigateTo({ ConversationScreen(it, threadId) })
    }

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
                viewModel.activateFocusedRow(::openCreatedThread)
                true
            }
            FlipAction.SoftLeft -> {
                viewModel.startSelectedGroupIfAny(::openCreatedThread)
                true
            }
            FlipAction.SoftRight -> {
                if (viewModel.t9Digits.value.isNotEmpty()) {
                    viewModel.clearT9()
                } else {
                    goBack()
                }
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
                viewModel.toggleFocusedForGroup()
                true
            }
            FlipAction.Back -> {
                goBack()
                true
            }
            else -> super.onKeyDown(keyCode, event)
        }
    }

    @Composable
    override fun Content() {
        val themeColors by LightThemeController.colors.collectAsState()
        val contacts by viewModel.contacts.collectAsState()
        val t9Digits by viewModel.t9Digits.collectAsState()
        val selected by viewModel.selectedRecipients.collectAsState()
        val focusedIndex by viewModel.focusedIndex.collectAsState()
        val isLoading by viewModel.isLoading.collectAsState()
        val statusBanner by viewModel.statusBanner.collectAsState()

        val rows = NewChatViewModel.buildVisibleRows(contacts, t9Digits, selected)
        val clampedFocus = if (rows.isEmpty()) 0 else focusedIndex.coerceIn(0, rows.lastIndex)

        val listState = rememberLazyListState()
        LaunchedEffect(clampedFocus, rows.size) {
            if (rows.isNotEmpty()) {
                listState.animateScrollToItem(clampedFocus)
            }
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
                    title = "NEW CHAT",
                    badge = if (selected.isNotEmpty()) "GRP:${selected.size}" else "${contacts.size}",
                    badgeInverted = selected.isNotEmpty(),
                    onBackClick = { goBack() },
                )

                // T9 search / E.164 entry bar
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 3.dp)
                        .border(1.dp, colors.content)
                        .padding(horizontal = 6.dp, vertical = 3.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    FlipText(
                        text = if (t9Digits.isEmpty()) "0-9: T9 / E.164  #: group" else "T9: $t9Digits",
                        role = FlipTextRole.Meta,
                        color = if (t9Digits.isEmpty()) colors.contentSecondary else colors.content,
                        monospace = true,
                        maxLines = 1,
                    )
                    if (t9Digits.isNotEmpty()) {
                        FlipText(
                            text = "[* CLR]",
                            role = FlipTextRole.Meta,
                            color = colors.contentSecondary,
                            monospace = true,
                            modifier = Modifier.lightClickable { viewModel.clearT9() },
                        )
                    }
                }

                if (!statusBanner.isNullOrBlank()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(colors.content)
                            .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 3.dp),
                    ) {
                        FlipText(
                            text = statusBanner!!,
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
                    if (isLoading) {
                        item(key = "loading_contacts") {
                            EmptyStateBanner(
                                title = "Loading contacts...",
                                subtitle = "Type 7+ digits anytime to message a number directly.",
                            )
                        }
                    } else if (rows.isEmpty()) {
                        item(key = "no_contacts") {
                            EmptyStateBanner(
                                title = "No matching contacts",
                                subtitle = "Enter 7+ digits on keypad for direct E.164 chat.",
                            )
                        }
                    } else {
                        itemsIndexed(rows) { index, row ->
                            when (row) {
                                is NewChatRow.StartGroup -> {
                                    val names = row.recipients.joinToString(", ") { it.displayName }
                                    FocusRow(
                                        title = "Start Group (${row.recipients.size})",
                                        subtitle = names,
                                        trailing = "GO",
                                        focused = index == clampedFocus,
                                        onClick = {
                                            viewModel.setFocus(index)
                                            viewModel.activateFocusedRow(::openCreatedThread)
                                        },
                                    )
                                }
                                is NewChatRow.DirectDial -> {
                                    FocusRow(
                                        title = "Dial ${row.e164}",
                                        subtitle = "Direct E.164 RCS (# to add to group)",
                                        trailing = "E164",
                                        focused = index == clampedFocus,
                                        onClick = {
                                            viewModel.setFocus(index)
                                            viewModel.activateFocusedRow(::openCreatedThread)
                                        },
                                    )
                                }
                                is NewChatRow.ContactRow -> {
                                    FocusRow(
                                        title = row.contact.name,
                                        subtitle = if (row.selected) "Selected for group (# to toggle)" else "# to add to group",
                                        trailing = if (row.selected) "[X]" else "[ ]",
                                        focused = index == clampedFocus,
                                        onClick = {
                                            viewModel.setFocus(index)
                                            viewModel.activateFocusedRow(::openCreatedThread)
                                        },
                                    )
                                }
                            }
                        }
                    }
                }

                SoftKeyBar(
                    left = if (selected.isNotEmpty()) "GROUP" else "CHAT",
                    center = "SELECT",
                    right = if (t9Digits.isNotEmpty()) "CLEAR" else "BACK",
                    onLeftClick = { viewModel.startSelectedGroupIfAny(::openCreatedThread) },
                    onCenterClick = { viewModel.activateFocusedRow(::openCreatedThread) },
                    onRightClick = {
                        if (t9Digits.isNotEmpty()) viewModel.clearT9() else goBack()
                    },
                )
            }
        }
    }
}
