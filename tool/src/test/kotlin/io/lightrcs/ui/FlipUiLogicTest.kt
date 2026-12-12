package io.lightrcs.ui

import io.lightrcs.data.DeliveryState
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FlipUiLogicTest {

    // -------------------------------------------------------------------------
    // 1. FlipKeyMap.wrapIndex boundary & wrap-around tests
    // -------------------------------------------------------------------------

    @Test
    fun wrapIndexHandlesZeroOneAndNegativeCountsSafely() {
        assertEquals(0, FlipKeyMap.wrapIndex(0, 1, 0))
        assertEquals(0, FlipKeyMap.wrapIndex(0, -1, 0))
        assertEquals(0, FlipKeyMap.wrapIndex(3, 5, -2))
        assertEquals(0, FlipKeyMap.wrapIndex(0, 1, 1))
        assertEquals(0, FlipKeyMap.wrapIndex(0, -1, 1))
        assertEquals(0, FlipKeyMap.wrapIndex(42, -99, 1))
    }

    @Test
    fun wrapIndexWrapsBothDirectionsAndExtremeDeltas() {
        assertEquals(0, FlipKeyMap.wrapIndex(4, 1, 5))
        assertEquals(4, FlipKeyMap.wrapIndex(0, -1, 5))
        assertEquals(2, FlipKeyMap.wrapIndex(0, -3, 5))
        assertEquals(3, FlipKeyMap.wrapIndex(1, 12, 5))
        assertEquals(1, FlipKeyMap.wrapIndex(4, -8, 5))

        // Extreme int boundaries must never throw or return out-of-range indices.
        val minWrapped = FlipKeyMap.wrapIndex(0, Int.MIN_VALUE, 7)
        val maxWrapped = FlipKeyMap.wrapIndex(6, Int.MAX_VALUE, 7)
        assertTrue(minWrapped in 0 until 7, "Expected 0..6, got $minWrapped")
        assertTrue(maxWrapped in 0 until 7, "Expected 0..6, got $maxWrapped")
    }

    // -------------------------------------------------------------------------
    // 2. T9Matcher accuracy & 500-contact < 16 ms keypress benchmark
    // -------------------------------------------------------------------------

    @Test
    fun t9MatcherDigitsForNameAndPrefixMatching() {
        assertEquals("25423076484", T9Matcher.digitsForName("Alice Smith"))
        assertEquals("15550100100", T9Matcher.digitsForName("+1-555-010-0100"))
        assertTrue(T9Matcher.matchesPrefix("+1 (555) 010-0100", "1555010"))
        assertEquals("", T9Matcher.digitsForName(""))

        assertTrue(T9Matcher.matchesPrefix("Alice Smith", ""))
        assertTrue(T9Matcher.matchesPrefix("Alice Smith", "254")) // Ali
        assertTrue(T9Matcher.matchesPrefix("Alice Smith", "764")) // Smi (word boundary)
        assertTrue(T9Matcher.matchesPrefix("Alice Smith", "25423076")) // Alice Sm
        assertFalse(T9Matcher.matchesPrefix("Alice Smith", "999"))
        assertFalse(T9Matcher.matchesPrefix("", "2"))

        // Phone number E.164 matching
        assertTrue(T9Matcher.matchesPrefix("+15550100200", "1555"))
        assertTrue(T9Matcher.matchesPrefix("+15550100200", "555010"))
    }

    @Test
    fun t9MatcherFilters500ContactDirectoryUnder16MsPerKeypress() {
        val firstNames = listOf(
            "Alice", "Bob", "Charlie", "Diana", "Elena", "Frank", "Grace", "Henry", "Iris", "Jack",
            "Kara", "Liam", "Maya", "Noah", "Olivia", "Paul", "Quinn", "Rosa", "Sam", "Tina",
            "Uma", "Victor", "Wendy", "Xavier", "Yara", "Zane",
        )
        val lastNames = listOf(
            "Anderson", "Brooks", "Chen", "Davis", "Evans", "Foster", "Garcia", "Hayes", "Iverson", "Jensen",
            "Keller", "Lopez", "Miller", "Nguyen", "Ortiz", "Patel", "Quincy", "Reed", "Smith", "Torres",
        )
        val directory = List(500) { i ->
            val first = firstNames[i % firstNames.size]
            val last = lastNames[(i / firstNames.size) % lastNames.size]
            "$first $last #$i"
        }

        // Verify accuracy on known prefix "25423" ("Alice")
        val aliceMatches = directory.filter { T9Matcher.matchesPrefix(it, "25423") }
        assertTrue(aliceMatches.isNotEmpty())
        assertTrue(aliceMatches.all { it.startsWith("Alice ") })

        // Verify word-boundary accuracy on "72835" ("Patel")
        val patelMatches = directory.filter { T9Matcher.matchesPrefix(it, "72835") }
        assertTrue(patelMatches.isNotEmpty())
        assertTrue(patelMatches.all { it.contains("Patel") })

        // Warm up JIT once, then time 5 realistic incremental keypresses over all 500 contacts.
        val queries = listOf("2", "25", "254", "764", "72835")
        queries.forEach { q -> directory.count { T9Matcher.matchesPrefix(it, q) } }

        for (query in queries) {
            val startNs = System.nanoTime()
            val hits = directory.filter { T9Matcher.matchesPrefix(it, query) }
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0
            assertTrue(hits.isNotEmpty(), "Expected matches for query $query")
            assertTrue(
                elapsedMs < 16.0,
                "T9 filtering 500 contacts for '$query' took ${"%.2f".format(elapsedMs)} ms (budget < 16 ms)",
            )
        }
    }

    // -------------------------------------------------------------------------
    // 3. T9MultiTapState transitions (multi-tap, 700ms commit, mode, backspace, QR)
    // -------------------------------------------------------------------------

    @Test
    fun multiTapCyclesSameKeyAndCommitsOnTimeoutOrDifferentKey() {
        var s = T9MultiTapState(inputMode = T9InputMode.LOWER)

        // Tap '2' three times within 700ms -> 'a' -> 'b' -> 'c'
        s = s.onDigit('2', 1_000L)
        assertEquals('a', s.pendingChar())
        assertEquals("a", s.displayText)

        s = s.onDigit('2', 1_250L)
        assertEquals('b', s.pendingChar())

        s = s.onDigit('2', 1_500L)
        assertEquals('c', s.pendingChar())

        // Tap '2' fourth time -> '2', fifth time wraps back to 'a'
        s = s.onDigit('2', 1_700L)
        assertEquals('2', s.pendingChar())
        s = s.onDigit('2', 1_900L)
        assertEquals('a', s.pendingChar())

        // Pressing a different digit ('8') immediately commits 'a' and starts 't'
        s = s.onDigit('8', 2_000L)
        assertEquals("a", s.committedText)
        assertEquals('t', s.pendingChar())
        assertEquals("at", s.displayText)

        // Timeout check before 700ms does NOT commit
        s = s.onTimeoutCheck(2_500L)
        assertEquals('t', s.pendingChar())

        // Timeout check at >= 700ms commits 't'
        s = s.onTimeoutCheck(2_700L)
        assertNull(s.pendingChar())
        assertEquals("at", s.committedText)
        assertEquals("at", s.finalText())
    }

    @Test
    fun modeCyclingTitleCaseAndDigitsMode() {
        var s = T9MultiTapState(inputMode = T9InputMode.LOWER)
        assertEquals("abc", s.inputMode.label)

        // Cycle LOWER -> TITLE
        s = s.onCycleMode()
        assertEquals(T9InputMode.TITLE, s.inputMode)
        assertEquals("Abc", s.inputMode.label)

        // First char in TITLE mode is capitalized, subsequent char lowercase
        s = s.onDigit('4', 1_000L).onDigit('4', 1_100L) // 'H'
        assertEquals('H', s.pendingChar())
        s = s.onDigit('4', 2_000L).onDigit('4', 2_100L).onDigit('4', 2_200L) // commits 'H', starts 'i'
        s = s.commitPending()
        assertEquals("Hi", s.committedText)

        // Cycle TITLE -> DIGITS ('123')
        s = s.onCycleMode()
        assertEquals(T9InputMode.DIGITS, s.inputMode)
        assertEquals("123", s.inputMode.label)

        // Digits insert immediately with zero pending state
        s = s.onDigit('5', 3_000L).onDigit('5', 3_050L)
        assertNull(s.pendingChar())
        assertEquals("Hi55", s.committedText)

        // Cycle DIGITS -> LOWER ('abc')
        s = s.onCycleMode()
        assertEquals(T9InputMode.LOWER, s.inputMode)
    }

    @Test
    fun backspaceCancelsPendingFirstThenDeletesBeforeCursor() {
        var s = T9MultiTapState(inputMode = T9InputMode.LOWER)
        s = s.onDigit('6', 1_000L).commitPending() // "m"
        s = s.onDigit('3', 2_000L) // pending 'd'
        assertEquals("md", s.displayText)

        // First backspace cancels uncommitted 'd', preserving "m"
        s = s.onBackspace()
        assertNull(s.pendingChar())
        assertEquals("m", s.committedText)

        // Second backspace removes "m"
        s = s.onBackspace()
        assertEquals("", s.committedText)

        // Third backspace on empty string is a safe no-op
        s = s.onBackspace()
        assertEquals("", s.committedText)
        assertEquals(0, s.cursorPos)
    }

    @Test
    fun cursorMovementAllowsMidStringInsertion() {
        var s = T9MultiTapState(inputMode = T9InputMode.LOWER)
        s = s.onDigit('2', 100L).commitPending() // "a"
        s = s.onDigit('3', 200L).commitPending() // "ad"
        s = s.onMoveLeft() // cursor between 'a' and 'd'
        assertEquals(1, s.cursorPos)

        s = s.onDigit('6', 300L).commitPending() // insert 'm' -> "amd"
        assertEquals("amd", s.committedText)
        assertEquals(2, s.cursorPos)
    }

    @Test
    fun quickReplyPickerExposesSixRepliesAndWrapsCleanly() {
        assertEquals(
            listOf("On my way", "Call you soon", "Yes", "No", "Running late", "Thanks!"),
            T9MultiTapState.QUICK_REPLIES,
        )

        var s = T9MultiTapState()
        assertFalse(s.quickReplyMode)

        // DPAD_DOWN opens Quick Reply picker at index 0 ("On my way")
        s = s.onMoveDown()
        assertTrue(s.quickReplyMode)
        assertEquals(0, s.quickReplyIndex)

        // DPAD_RIGHT / LEFT cycles across all 6 replies with wrap-around
        s = s.onMoveRight()
        assertEquals(1, s.quickReplyIndex)
        s = s.onMoveLeft().onMoveLeft()
        assertEquals(5, s.quickReplyIndex) // wrapped to "Thanks!"

        // Applying Quick Reply populates finalText and exits quickReplyMode
        s = s.applyQuickReply()
        assertFalse(s.quickReplyMode)
        assertEquals("Thanks!", s.finalText())

        // Direct digit '3' while in quickReplyMode selects "Yes"
        s = s.onMoveDown().onDigit('3', 1_000L)
        assertFalse(s.quickReplyMode)
        assertEquals("Yes", s.finalText())
    }

    // -------------------------------------------------------------------------
    // 4. Flip 480x640 Typography Floor & Helper Checks
    // -------------------------------------------------------------------------

    @Test
    fun flipTypographyEnforces12SpFloorOn480x640CompactDisplay() {
        // Light Flip 2.8" 480x640 xhdpi => 240x320 dp
        val flip = FlipMetrics.compute(screenWidthDp = 240, screenHeightDp = 320)
        assertTrue(flip.isCompactFlip, "240x320 dp must activate compact Flip metrics")
        assertTrue(flip.metaSp >= 12f, "Meta font must be >= 12sp, got ${flip.metaSp}")
        assertTrue(flip.bodySp >= 14f, "Body font must be >= 14sp, got ${flip.bodySp}")
        assertTrue(flip.headerSp >= 16f, "Header font must be >= 16sp, got ${flip.headerSp}")
        assertTrue(flip.rowPadVerticalDp in 4f..8f, "Flip vertical padding must be compact 4..8dp")

        // Even smaller edge viewport still preserves >= 12sp floor
        val tiny = FlipMetrics.compute(screenWidthDp = 200, screenHeightDp = 240)
        assertTrue(tiny.isCompactFlip)
        assertTrue(tiny.metaSp >= 12f)
        assertTrue(tiny.bodySp >= 12f)
        assertTrue(tiny.headerSp >= 12f)

        // Light Phone III / larger screens scale cleanly without dropping below 12sp
        val lp3 = FlipMetrics.compute(screenWidthDp = 390, screenHeightDp = 450)
        assertFalse(lp3.isCompactFlip)
        assertTrue(lp3.metaSp >= 12f)
        assertTrue(lp3.bodySp >= 14f)
        assertTrue(lp3.headerSp >= 16f)
    }

    @Test
    fun deliveryGlyphsAndSafetyNumberFormattingMatchSpec() {
        assertEquals("...", deliveryGlyph(DeliveryState.QUEUED))
        assertEquals("v", deliveryGlyph(DeliveryState.SENT))
        assertEquals("vv", deliveryGlyph(DeliveryState.DELIVERED))
        assertEquals("R", deliveryGlyph(DeliveryState.READ))
        assertEquals("!", deliveryGlyph(DeliveryState.FAILED))

        val sixty = "1234567890".repeat(6)
        val formatted = formatSafetyNumberBlocks(sixty)
        assertEquals(3, formatted.lines().size)
        assertTrue(formatted.lines().all { it.split(' ').size == 4 })
        assertEquals("+15550100100", NewChatViewModel.formatDigitsAsE164("5550100100"))
        assertEquals("+15550100200", NewChatViewModel.formatDigitsAsE164("15550100200"))
    }

    // -------------------------------------------------------------------------
    // 5. DiagnosticsScreen Unified D-Pad Focus Coverage (No Scroll Trap!)
    // -------------------------------------------------------------------------

    @Test
    fun diagnosticsFocusCoversTelemetryCardsSafetyQrAndAllActionRows() {
        // Case A: Safety Number + QR present AND active MLS group present
        val staticWithSafety = DiagnosticsNavigation.staticCardCount(hasSafetyNumber = true)
        val actionsWithGroup = DiagnosticsNavigation.actionCount(hasActiveGroup = true)
        val totalWithSafety = DiagnosticsNavigation.totalItemCount(
            hasSafetyNumber = true,
            hasActiveGroup = true,
        )
        assertEquals(4, staticWithSafety)
        assertEquals(5, actionsWithGroup)
        assertEquals(9, totalWithSafety)

        // Stepping DPAD_DOWN from index 0 must visit EVERY telemetry card (0..2),
        // the Safety Number + QR card (3), AND every action row (4..8), then wrap to 0.
        var focus = 0
        val visited = mutableListOf(focus)
        repeat(totalWithSafety) {
            focus = FlipKeyMap.wrapIndex(focus, 1, totalWithSafety)
            visited.add(focus)
        }
        assertEquals(listOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 0), visited)

        // Stepping DPAD_UP from index 0 wraps to last action row (8), never skipping 0..(static-1).
        assertEquals(8, FlipKeyMap.wrapIndex(0, -1, totalWithSafety))

        // Static cards (0..3) map to null action; action rows (4..8) map to 0..4.
        for (cardIdx in 0 until staticWithSafety) {
            assertNull(
                DiagnosticsNavigation.actionIndexFor(cardIdx, hasSafetyNumber = true, hasActiveGroup = true),
                "Card index $cardIdx must not invoke an action directly",
            )
        }
        for (a in 0 until actionsWithGroup) {
            assertEquals(
                a,
                DiagnosticsNavigation.actionIndexFor(
                    staticWithSafety + a,
                    hasSafetyNumber = true,
                    hasActiveGroup = true,
                ),
            )
        }

        // Case B: No safety number & no active group (3 telemetry cards + 4 actions = 7 items)
        val totalMinimal = DiagnosticsNavigation.totalItemCount(
            hasSafetyNumber = false,
            hasActiveGroup = false,
        )
        assertEquals(7, totalMinimal)
        assertNull(DiagnosticsNavigation.actionIndexFor(0, hasSafetyNumber = false, hasActiveGroup = false))
        assertNull(DiagnosticsNavigation.actionIndexFor(2, hasSafetyNumber = false, hasActiveGroup = false))
        assertEquals(0, DiagnosticsNavigation.actionIndexFor(3, hasSafetyNumber = false, hasActiveGroup = false))
        assertEquals(3, DiagnosticsNavigation.actionIndexFor(6, hasSafetyNumber = false, hasActiveGroup = false))
    }
}
