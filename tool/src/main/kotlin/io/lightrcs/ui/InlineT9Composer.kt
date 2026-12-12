package io.lightrcs.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.thelightphone.sdk.ui.LightThemeTokens
import kotlinx.coroutines.delay

enum class T9InputMode(val label: String) {
    LOWER("abc"),
    TITLE("Abc"),
    DIGITS("123"),
    ;

    fun next(): T9InputMode = when (this) {
        LOWER -> TITLE
        TITLE -> DIGITS
        DIGITS -> LOWER
    }
}

/**
 * Pure-Kotlin ITU-T E.161 hardware multi-tap T9 + Quick Reply state machine.
 *
 * Exported as an immutable state transition model so both Compose screens and pure-JVM
 * `kotlin-test` unit tests can verify every multi-tap, timeout, mode-cycle, backspace,
 * cursor, and Quick Reply transition deterministically.
 */
data class T9MultiTapState(
    val committedText: String = "",
    val cursorPos: Int = 0,
    val pendingDigit: Char? = null,
    val pendingTapIndex: Int = 0,
    val pendingStartedAtMs: Long = 0L,
    val inputMode: T9InputMode = T9InputMode.TITLE,
    val quickReplyMode: Boolean = false,
    val quickReplyIndex: Int = 0,
) {
    val safeCursor: Int
        get() = cursorPos.coerceIn(0, committedText.length)

    /** Returns the currently uncommitted multi-tap character (cased per [inputMode]), or `null`. */
    fun pendingChar(): Char? {
        val digit = pendingDigit ?: return null
        val table = KEY_CHARS[digit] ?: return null
        val raw = table[pendingTapIndex % table.length]
        return applyCase(raw, shouldCapitalizeAt(committedText, safeCursor, inputMode))
    }

    /** Full text preview including any uncommitted pending character at [safeCursor]. */
    val displayText: String
        get() {
            val pending = pendingChar() ?: return committedText
            val pos = safeCursor
            return buildString(committedText.length + 1) {
                append(committedText, 0, pos)
                append(pending)
                append(committedText, pos, committedText.length)
            }
        }

    /** Handles a numeric keypad press (`'0'..'9'`) at monotonic/wall timestamp [nowMs]. */
    fun onDigit(digit: Char, nowMs: Long): T9MultiTapState {
        if (digit !in KEY_CHARS) return this

        if (quickReplyMode) {
            val qrIdx = digit - '1'
            if (qrIdx in QUICK_REPLIES.indices) {
                val reply = QUICK_REPLIES[qrIdx]
                return copy(
                    committedText = reply,
                    cursorPos = reply.length,
                    pendingDigit = null,
                    pendingTapIndex = 0,
                    quickReplyMode = false,
                    quickReplyIndex = qrIdx,
                )
            }
            // Any other digit exits Quick Reply mode and types into composer.
            return copy(quickReplyMode = false).onDigit(digit, nowMs)
        }

        if (inputMode == T9InputMode.DIGITS) {
            val base = commitPending()
            val pos = base.safeCursor
            val nextText = buildString(base.committedText.length + 1) {
                append(base.committedText, 0, pos)
                append(digit)
                append(base.committedText, pos, base.committedText.length)
            }
            return base.copy(
                committedText = nextText,
                cursorPos = pos + 1,
                pendingDigit = null,
                pendingTapIndex = 0,
                pendingStartedAtMs = 0L,
            )
        }

        val chars = KEY_CHARS[digit] ?: return this
        val withinWindow = pendingDigit == digit && (nowMs - pendingStartedAtMs) in 0L until MULTI_TAP_TIMEOUT_MS
        if (withinWindow) {
            return copy(
                pendingTapIndex = (pendingTapIndex + 1) % chars.length,
                pendingStartedAtMs = nowMs,
            )
        }

        val committed = commitPending()
        return committed.copy(
            pendingDigit = digit,
            pendingTapIndex = 0,
            pendingStartedAtMs = nowMs,
        )
    }

    /** Commits any uncommitted multi-tap character into [committedText] at [safeCursor]. */
    fun commitPending(): T9MultiTapState {
        val ch = pendingChar() ?: return copy(pendingDigit = null, pendingTapIndex = 0)
        val pos = safeCursor
        val nextText = buildString(committedText.length + 1) {
            append(committedText, 0, pos)
            append(ch)
            append(committedText, pos, committedText.length)
        }
        return copy(
            committedText = nextText,
            cursorPos = pos + 1,
            pendingDigit = null,
            pendingTapIndex = 0,
            pendingStartedAtMs = 0L,
        )
    }

    /** Auto-commits the pending character if [MULTI_TAP_TIMEOUT_MS] (700 ms) has elapsed. */
    fun onTimeoutCheck(nowMs: Long): T9MultiTapState {
        if (pendingDigit == null) return this
        return if ((nowMs - pendingStartedAtMs) >= MULTI_TAP_TIMEOUT_MS) {
            commitPending()
        } else {
            this
        }
    }

    /** Cycles `#` mode: `abc` -> `Abc` -> `123` -> `abc`. */
    fun onCycleMode(): T9MultiTapState {
        val committed = commitPending()
        return committed.copy(
            inputMode = committed.inputMode.next(),
            quickReplyMode = false,
        )
    }

    /** Handles `*` / `DEL`: closes Quick Replies, cancels pending char, or deletes before cursor. */
    fun onBackspace(): T9MultiTapState {
        if (quickReplyMode) {
            return copy(quickReplyMode = false)
        }
        if (pendingDigit != null) {
            return copy(
                pendingDigit = null,
                pendingTapIndex = 0,
                pendingStartedAtMs = 0L,
            )
        }
        val pos = safeCursor
        if (pos <= 0) return this
        val nextText = committedText.removeRange(pos - 1, pos)
        return copy(
            committedText = nextText,
            cursorPos = pos - 1,
        )
    }

    /** Moves cursor left or cycles Quick Replies when picker is active (or text is empty). */
    fun onMoveLeft(): T9MultiTapState {
        if (quickReplyMode) {
            return copy(quickReplyIndex = FlipKeyMap.wrapIndex(quickReplyIndex, -1, QUICK_REPLIES.size))
        }
        val committed = commitPending()
        if (committed.committedText.isEmpty()) {
            return committed.copy(
                quickReplyMode = true,
                quickReplyIndex = FlipKeyMap.wrapIndex(quickReplyIndex, -1, QUICK_REPLIES.size),
            )
        }
        return committed.copy(cursorPos = (committed.safeCursor - 1).coerceAtLeast(0))
    }

    /** Moves cursor right or cycles Quick Replies when picker is active (or text is empty). */
    fun onMoveRight(): T9MultiTapState {
        if (quickReplyMode) {
            return copy(quickReplyIndex = FlipKeyMap.wrapIndex(quickReplyIndex, 1, QUICK_REPLIES.size))
        }
        val committed = commitPending()
        if (committed.committedText.isEmpty()) {
            return committed.copy(quickReplyMode = true, quickReplyIndex = 0)
        }
        return committed.copy(
            cursorPos = (committed.safeCursor + 1).coerceAtMost(committed.committedText.length),
        )
    }

    /** Moves up inside Quick Reply picker, or returns from Quick Reply picker to text editing. */
    fun onMoveUp(): T9MultiTapState {
        if (!quickReplyMode) {
            return commitPending().copy(quickReplyMode = true, quickReplyIndex = QUICK_REPLIES.lastIndex)
        }
        return if (quickReplyIndex == 0) {
            copy(quickReplyMode = false)
        } else {
            copy(quickReplyIndex = quickReplyIndex - 1)
        }
    }

    /** Opens Quick Reply picker or advances to the next Quick Reply. */
    fun onMoveDown(): T9MultiTapState {
        if (!quickReplyMode) {
            return commitPending().copy(quickReplyMode = true, quickReplyIndex = 0)
        }
        return copy(quickReplyIndex = FlipKeyMap.wrapIndex(quickReplyIndex, 1, QUICK_REPLIES.size))
    }

    /** Selects the currently focused Quick Reply and places it in the composer. */
    fun applyQuickReply(index: Int = quickReplyIndex): T9MultiTapState {
        val safeIdx = index.coerceIn(0, QUICK_REPLIES.lastIndex)
        val chosen = QUICK_REPLIES[safeIdx]
        return copy(
            committedText = chosen,
            cursorPos = chosen.length,
            pendingDigit = null,
            pendingTapIndex = 0,
            quickReplyMode = false,
            quickReplyIndex = safeIdx,
        )
    }

    /** Returns the final committed text ready to send. */
    fun finalText(): String = commitPending().committedText.trim()

    companion object {
        const val MULTI_TAP_TIMEOUT_MS: Long = 700L

        val QUICK_REPLIES: List<String> = listOf(
            "On my way",
            "Call you soon",
            "Yes",
            "No",
            "Running late",
            "Thanks!",
        )

        val KEY_CHARS: Map<Char, String> = mapOf(
            '1' to ".,?!'-@:/1",
            '2' to "abc2",
            '3' to "def3",
            '4' to "ghi4",
            '5' to "jkl5",
            '6' to "mno6",
            '7' to "pqrs7",
            '8' to "tuv8",
            '9' to "wxyz9",
            '0' to " 0",
        )

        private fun shouldCapitalizeAt(text: String, cursor: Int, mode: T9InputMode): Boolean {
            if (mode != T9InputMode.TITLE) return false
            if (cursor == 0) return true
            val before = text.substring(0, cursor).trimEnd()
            if (before.isEmpty()) return true
            val last = before.last()
            return last == '.' || last == '!' || last == '?' || last == '\n'
        }

        private fun applyCase(c: Char, uppercase: Boolean): Char =
            if (uppercase && c.isLetter()) c.uppercaseChar() else c
    }
}

/**
 * Hardware-native ITU-T E.161 multi-tap T9 composer + 6 one-tap Quick Replies.
 *
 * Automatically invoked on Light Flip whenever `lightContext.textEntry.isKeyboardAvailable != true`,
 * eliminating any touch-only keyboard trap.
 */
@Composable
fun InlineT9Composer(
    state: T9MultiTapState,
    onCommitTimeout: () -> Unit,
    onQuickReplyPick: (Int) -> Unit,
    onSend: () -> Unit,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    val qrListState = rememberLazyListState()

    // 700 ms auto-commit timer for pending multi-tap character.
    LaunchedEffect(state.pendingDigit, state.pendingTapIndex, state.pendingStartedAtMs) {
        if (state.pendingDigit != null) {
            delay(T9MultiTapState.MULTI_TAP_TIMEOUT_MS)
            onCommitTimeout()
        }
    }

    LaunchedEffect(state.quickReplyMode, state.quickReplyIndex) {
        if (state.quickReplyMode) {
            qrListState.animateScrollToItem(state.quickReplyIndex)
        }
    }

    val beforeCursor = state.committedText.substring(0, state.safeCursor)
    val afterCursor = state.committedText.substring(state.safeCursor)
    val pending = state.pendingChar()
    val renderedText = buildString {
        append(beforeCursor)
        if (pending != null) {
            append('[').append(pending).append(']')
        } else {
            append('|')
        }
        append(afterCursor)
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.background)
            .border(2.dp, colors.content),
    ) {
        // Composer header strip
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.content)
                .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            FlipText(
                text = if (state.quickReplyMode) "QUICK REPLIES" else "T9 REPLY",
                role = FlipTextRole.Meta,
                color = colors.background,
                monospace = true,
                bold = true,
            )
            FlipText(
                text = "[${state.inputMode.label}] ${state.displayText.length}",
                role = FlipTextRole.Meta,
                color = colors.background,
                monospace = true,
            )
        }

        // Editable text viewport
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 6.dp)
                .border(1.dp, if (state.quickReplyMode) colors.contentSecondary else colors.content)
                .padding(horizontal = 6.dp, vertical = 6.dp),
        ) {
            FlipText(
                text = if (state.displayText.isEmpty() && pending == null) {
                    "| Type 2-9 or press ↓ for Quick Replies"
                } else {
                    renderedText
                },
                role = FlipTextRole.Body,
                color = if (state.displayText.isEmpty() && pending == null) {
                    colors.contentSecondary
                } else {
                    colors.content
                },
                maxLines = if (metrics.isCompactFlip) 3 else 4,
            )
        }

        // Compact hardware legend
        FlipText(
            text = "2-9:type  0:spc  #:${state.inputMode.next().label}  *:del  ↓:quick",
            role = FlipTextRole.Meta,
            color = colors.contentSecondary,
            monospace = true,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = metrics.headerPadHorizontalDp.dp),
        )

        Spacer(modifier = Modifier.height(4.dp))

        // Quick Replies list (compact & scrollable for 480x640 Flip height)
        LazyColumn(
            state = qrListState,
            modifier = Modifier
                .fillMaxWidth()
                .height(if (metrics.isCompactFlip) 104.dp else 156.dp)
                .padding(horizontal = metrics.headerPadHorizontalDp.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            itemsIndexed(T9MultiTapState.QUICK_REPLIES) { index, reply ->
                FocusRow(
                    title = "${index + 1}. $reply",
                    focused = state.quickReplyMode && state.quickReplyIndex == index,
                    onClick = { onQuickReplyPick(index) },
                )
            }
        }

        Spacer(modifier = Modifier.height(4.dp))

        SoftKeyBar(
            left = "SEND",
            center = if (state.quickReplyMode) "PICK" else "SEND",
            right = "CANCEL",
            onLeftClick = onSend,
            onCenterClick = {
                if (state.quickReplyMode) {
                    onQuickReplyPick(state.quickReplyIndex)
                } else {
                    onSend()
                }
            },
            onRightClick = onCancel,
        )
    }
}
