package io.lightrcs.ui

import android.view.KeyEvent

/**
 * Semantic hardware key actions for Light Flip D-pad + ITU-T E.161 T9 keypad navigation.
 *
 * Isolates raw Android [KeyEvent] codes in one place so any Light Flip firmware remapping
 * is a single-file update.
 */
sealed interface FlipAction {
    data object Up : FlipAction
    data object Down : FlipAction
    data object Left : FlipAction
    data object Right : FlipAction
    data object Select : FlipAction
    data object Back : FlipAction
    data object SoftLeft : FlipAction
    data object SoftRight : FlipAction
    data object Clear : FlipAction
    data object Pound : FlipAction
    data class Digit(val digit: Char) : FlipAction
}

object FlipKeyMap {

    /**
     * Maps a raw Android hardware [keyCode] to a semantic [FlipAction], or `null` if the
     * key should be left unhandled for LightOS system routing.
     */
    fun mapKey(keyCode: Int): FlipAction? = when (keyCode) {
        KeyEvent.KEYCODE_DPAD_UP -> FlipAction.Up
        KeyEvent.KEYCODE_DPAD_DOWN -> FlipAction.Down
        KeyEvent.KEYCODE_DPAD_LEFT -> FlipAction.Left
        KeyEvent.KEYCODE_DPAD_RIGHT -> FlipAction.Right

        KeyEvent.KEYCODE_DPAD_CENTER,
        KeyEvent.KEYCODE_ENTER,
        KeyEvent.KEYCODE_NUMPAD_ENTER -> FlipAction.Select

        KeyEvent.KEYCODE_BACK,
        KeyEvent.KEYCODE_ESCAPE -> FlipAction.Back

        KeyEvent.KEYCODE_SOFT_LEFT,
        KeyEvent.KEYCODE_MENU,
        KeyEvent.KEYCODE_F1 -> FlipAction.SoftLeft

        KeyEvent.KEYCODE_SOFT_RIGHT,
        KeyEvent.KEYCODE_F2 -> FlipAction.SoftRight

        KeyEvent.KEYCODE_DEL,
        KeyEvent.KEYCODE_CLEAR,
        KeyEvent.KEYCODE_STAR -> FlipAction.Clear

        KeyEvent.KEYCODE_POUND -> FlipAction.Pound

        KeyEvent.KEYCODE_0, KeyEvent.KEYCODE_NUMPAD_0 -> FlipAction.Digit('0')
        KeyEvent.KEYCODE_1, KeyEvent.KEYCODE_NUMPAD_1 -> FlipAction.Digit('1')
        KeyEvent.KEYCODE_2, KeyEvent.KEYCODE_NUMPAD_2 -> FlipAction.Digit('2')
        KeyEvent.KEYCODE_3, KeyEvent.KEYCODE_NUMPAD_3 -> FlipAction.Digit('3')
        KeyEvent.KEYCODE_4, KeyEvent.KEYCODE_NUMPAD_4 -> FlipAction.Digit('4')
        KeyEvent.KEYCODE_5, KeyEvent.KEYCODE_NUMPAD_5 -> FlipAction.Digit('5')
        KeyEvent.KEYCODE_6, KeyEvent.KEYCODE_NUMPAD_6 -> FlipAction.Digit('6')
        KeyEvent.KEYCODE_7, KeyEvent.KEYCODE_NUMPAD_7 -> FlipAction.Digit('7')
        KeyEvent.KEYCODE_8, KeyEvent.KEYCODE_NUMPAD_8 -> FlipAction.Digit('8')
        KeyEvent.KEYCODE_9, KeyEvent.KEYCODE_NUMPAD_9 -> FlipAction.Digit('9')
        else -> null
    }

    /**
     * Wraps a list focus cursor safely within `0 until count` for any `count` (`0`, `1`, `N`)
     * and any `current` / `delta` (including large negative values without integer overflow).
     */
    fun wrapIndex(current: Int, delta: Int, count: Int): Int {
        if (count <= 1) return 0
        val curMod = ((current % count) + count) % count
        val deltaMod = ((delta % count) + count) % count
        return (curMod + deltaMod) % count
    }
}

/**
 * High-speed ITU-T E.161 T9 prefix matcher designed to filter a 500-contact directory in `< 16 ms`
 * per keypress with minimal heap allocations.
 */
object T9Matcher {

    // ASCII 0..127 lookup table mapping each char directly to its ITU-T E.161 digit ('0'..'9')
    // or '\u0000' for non-alphanumeric separators.
    private val asciiToDigit = CharArray(128).apply {
        this[' '.code] = '0'
        for (c in '0'..'9') this[c.code] = c
        mapRange('a', 'c', '2')
        mapRange('d', 'f', '3')
        mapRange('g', 'i', '4')
        mapRange('j', 'l', '5')
        mapRange('m', 'o', '6')
        mapRange('p', 's', '7')
        mapRange('t', 'v', '8')
        mapRange('w', 'z', '9')
    }

    private fun CharArray.mapRange(start: Char, end: Char, digit: Char) {
        for (c in start..end) {
            this[c.code] = digit
            this[c.uppercaseChar().code] = digit
        }
    }

    /**
     * Converts [name] into its ITU-T E.161 numeric T9 representation (`'0'..'9'`), skipping
     * punctuation while mapping spaces to `'0'`.
     */
    fun digitsForName(name: String): String {
        if (name.isEmpty()) return ""
        val sb = StringBuilder(name.length)
        for (i in 0 until name.length) {
            val d = charToDigit(name[i])
            if (d != '\u0000') {
                sb.append(d)
            }
        }
        return sb.toString()
    }

    /**
     * Returns `true` when [digitSequence] is empty, or matches the T9 prefix of [text],
     * any word boundary inside [text], or a contiguous numeric substring in phone-like strings.
     */
    fun matchesPrefix(text: String, digitSequence: String): Boolean {
        val dLen = digitSequence.length
        if (dLen == 0) return true
        val tLen = text.length
        if (tLen == 0) return false

        // 1. Direct match from start of string (skipping leading punctuation like '+')
        if (matchesAt(text, 0, digitSequence)) return true

        // 2. Match starting at any word boundary inside text
        for (i in 1 until tLen) {
            val prev = text[i - 1]
            val cur = text[i]
            if (!isAlnum(prev) && isAlnum(cur)) {
                if (matchesAt(text, i, digitSequence)) return true
            }
        }

        // 3. Phone number substring fallback (e.g. "55501" inside "+15550100100")
        if (digitSequence[0] in '0'..'9') {
            for (i in 1 until tLen) {
                if (text[i] in '0'..'9' && matchesNumericAt(text, i, digitSequence)) {
                    return true
                }
            }
        }
        return false
    }

    private fun matchesAt(text: String, startIndex: Int, digits: String): Boolean {
        var tIdx = startIndex
        val tLen = text.length
        val dLen = digits.length
        for (dIdx in 0 until dLen) {
            val want = digits[dIdx]
            while (tIdx < tLen && !isAlnum(text[tIdx]) && !(want == '0' && text[tIdx] == ' ')) {
                tIdx++
            }
            if (tIdx >= tLen) return false
            val got = charToDigit(text[tIdx])
            if (got != want) return false
            tIdx++
        }
        return true
    }

    private fun matchesNumericAt(text: String, startIndex: Int, digits: String): Boolean {
        var tIdx = startIndex
        val tLen = text.length
        val dLen = digits.length
        for (dIdx in 0 until dLen) {
            while (tIdx < tLen && text[tIdx] !in '0'..'9') {
                tIdx++
            }
            if (tIdx >= tLen || text[tIdx] != digits[dIdx]) return false
            tIdx++
        }
        return true
    }

    private fun charToDigit(c: Char): Char {
        val code = c.code
        if (code < 128) return asciiToDigit[code]
        return when (c.lowercaseChar()) {
            in 'a'..'c', 'á', 'à', 'â', 'ä', 'ã', 'å', 'ç' -> '2'
            in 'd'..'f', 'é', 'è', 'ê', 'ë' -> '3'
            in 'g'..'i', 'í', 'ì', 'î', 'ï' -> '4'
            in 'j'..'l' -> '5'
            in 'm'..'o', 'ñ', 'ó', 'ò', 'ô', 'ö', 'õ' -> '6'
            in 'p'..'s', 'ß' -> '7'
            in 't'..'v', 'ú', 'ù', 'û', 'ü' -> '8'
            in 'w'..'z', 'ý', 'ÿ' -> '9'
            else -> '\u0000'
        }
    }

    private fun isAlnum(c: Char): Boolean {
        val code = c.code
        if (code < 128) {
            return (code in 'a'.code..'z'.code) ||
                (code in 'A'.code..'Z'.code) ||
                (code in '0'.code..'9'.code)
        }
        return c.isLetterOrDigit()
    }

    fun formatHint(digitSequence: String): String =
        if (digitSequence.isEmpty()) "" else "T9: $digitSequence"
}
