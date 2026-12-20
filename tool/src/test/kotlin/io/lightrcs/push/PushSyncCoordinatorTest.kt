package io.lightrcs.push

import io.lightrcs.provisioning.RcsProvisioningConfig
import kotlinx.coroutines.runBlocking
import java.util.Base64
import java.util.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PushSyncCoordinatorTest {
    private val testSecret = ByteArray(32) { i -> ((i * 19 + 0x3D) and 0xFF).toByte() }
    private val baseNowSec = 1_765_000_000L

    private fun sampleConfig(): RcsProvisioningConfig = RcsProvisioningConfig(
        version = 1,
        validitySeconds = 86_400L,
        msisdnE164 = "+15550100100",
        impuSipUri = "sip:+15550100100@ims.lab.local",
        impiAuthUser = "15550100100@ims.lab.local",
        sipAuthRealm = "ims.lab.local",
        sipAuthPassword = null,
        homeDomain = "ims.lab.local",
        sipProxyHost = "kamailio.ims.lab.local",
        sipProxyPort = 5061,
        msrpRelayHost = "acs.ims.lab.local",
        msrpRelayPort = 2855,
        ftHttpCsUri = "https://acs.ims.lab.local:8443/ft/v1/upload",
        ftHttpCsUser = null,
        ftHttpCsPwd = null,
        kdsBaseUri = "https://acs.ims.lab.local:8443/kds/v1",
        mailboxDrainUrl = "https://acs.ims.lab.local:8443/mailbox/drain",
        pushRegistrationUrl = "https://acs.ims.lab.local:8443/push/register",
        expiresAtEpochMs = (baseNowSec + 86_400L) * 1_000L,
    )

    @Test
    fun tickleIsStrictly32PureAsciiBase64urlAndSurvivesUtf8Roundtrip() {
        val rng = Random(2026L)
        val asciiRegex = Regex("""^[A-Za-z0-9_-]{32}$""")

        repeat(100) {
            val secret = ByteArray(32).also { rng.nextBytes(it) }
            val ts = baseNowSec + rng.nextInt(100_000)
            val flags = rng.nextInt(256)

            val wireStr = PushTickleCodec.encodeString(secret, ts, flags)
            assertEquals(32, wireStr.length)
            assertTrue(asciiRegex.matches(wireStr), "Non-Base64url char in '$wireStr'")

            val wireBytes = wireStr.toByteArray(Charsets.US_ASCII)
            // Simulate EmulatorHttpServer.kt:226 (`call.receiveText().toByteArray(UTF_8)`)
            val afterEmulatorTextDecode = String(wireBytes, Charsets.UTF_8).toByteArray(Charsets.UTF_8)
            assertContentEquals(wireBytes, afterEmulatorTextDecode)
            assertFalse(String(afterEmulatorTextDecode, Charsets.UTF_8).contains('\uFFFD'))

            val verified = assertIs<TickleVerificationResult.Valid>(
                PushTickleCodec.verify(afterEmulatorTextDecode, secret, nowEpochSec = ts),
            )
            assertEquals(PushTickleCodec.PROTOCOL_VERSION, verified.tickle.version)
            assertEquals(flags, verified.tickle.flags)
            assertEquals(ts, verified.tickle.timestampSec)
            assertEquals(16, verified.tickle.macTrunc16.size)
        }
    }

    @Test
    fun rejectsTamperedHmacWrongSecretAndWrongVersion() {
        val wire = PushTickleCodec.encodeBytes(
            secret = testSecret,
            timestampSec = baseNowSec,
            flags = PushTickle.FLAG_PAGER_PENDING or PushTickle.FLAG_MSRP_PENDING,
        )
        val valid = assertIs<TickleVerificationResult.Valid>(
            PushTickleCodec.verify(wire, testSecret, nowEpochSec = baseNowSec),
        )
        assertTrue(valid.tickle.hasPagerPending)
        assertTrue(valid.tickle.hasMsrpPending)
        assertFalse(valid.tickle.hasMlsWelcomePending)

        // Flip every byte of the decoded 24-byte frame -> re-encode -> verify rejected
        val rawFrame = Base64.getUrlDecoder().decode(wire)
        val encoder = Base64.getUrlEncoder().withoutPadding()
        for (pos in rawFrame.indices) {
            val mutated = rawFrame.copyOf()
            mutated[pos] = (mutated[pos].toInt() xor 0x01).toByte()
            val mutatedWire = encoder.encodeToString(mutated).toByteArray(Charsets.US_ASCII)
            val result = PushTickleCodec.verify(mutatedWire, testSecret, nowEpochSec = baseNowSec)
            if (pos == 0) {
                assertIs<TickleVerificationResult.InvalidVersion>(result)
            } else {
                assertIs<TickleVerificationResult.InvalidHmac>(result, "Expected InvalidHmac at byte $pos")
            }
        }

        // Wrong secret rejected
        val wrongSecret = testSecret.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        assertIs<TickleVerificationResult.InvalidHmac>(
            PushTickleCodec.verify(wire, wrongSecret, nowEpochSec = baseNowSec),
        )
    }

    @Test
    fun enforces300SecondReplayWindowExactly() {
        val wire = PushTickleCodec.encodeBytes(testSecret, timestampSec = baseNowSec)

        // Exact boundaries (+/- 300s) MUST pass
        assertIs<TickleVerificationResult.Valid>(
            PushTickleCodec.verify(wire, testSecret, nowEpochSec = baseNowSec - 300L),
        )
        assertIs<TickleVerificationResult.Valid>(
            PushTickleCodec.verify(wire, testSecret, nowEpochSec = baseNowSec + 300L),
        )

        // Just outside boundaries (+/- 301s) MUST fail
        assertIs<TickleVerificationResult.ReplayWindowExceeded>(
            PushTickleCodec.verify(wire, testSecret, nowEpochSec = baseNowSec - 301L),
        )
        assertIs<TickleVerificationResult.ReplayWindowExceeded>(
            PushTickleCodec.verify(wire, testSecret, nowEpochSec = baseNowSec + 301L),
        )
    }

    @Test
    fun rejectsInvalidLengthPaddingStandardBase64AndNonAsciiBytes() {
        val valid = PushTickleCodec.encodeString(testSecret, baseNowSec)
        val badPayloads = listOf(
            ByteArray(0),
            valid.dropLast(1).toByteArray(Charsets.US_ASCII), // 31 chars
            (valid + "A").toByteArray(Charsets.US_ASCII), // 33 chars
            (valid.dropLast(1) + "=").toByteArray(Charsets.US_ASCII), // padding '='
            (valid.dropLast(1) + "+").toByteArray(Charsets.US_ASCII), // non-url '+'
            (valid.dropLast(1) + "/").toByteArray(Charsets.US_ASCII), // non-url '/'
            (valid.dropLast(1) + " ").toByteArray(Charsets.US_ASCII), // whitespace
            ByteArray(32) { 0xFF.toByte() }, // raw non-ASCII bytes
            (valid.dropLast(3) + "\uFFFD").toByteArray(Charsets.UTF_8), // UTF-8 replacement char
        )
        for (bad in badPayloads) {
            assertIs<TickleVerificationResult.InvalidFormat>(
                PushTickleCodec.verify(bad, testSecret, nowEpochSec = baseNowSec),
                "Expected InvalidFormat for payload of size ${bad.size}",
            )
        }
    }

    @Test
    fun coordinatorDrainsOnceDedupesReplaysAndHandlesColdStartGracefully() = runBlocking {
        var drainCalls = 0
        var activeConfig: RcsProvisioningConfig? = sampleConfig()
        var currentSec = baseNowSec

        val coordinator = PushSyncCoordinator(
            secretProvider = { testSecret.copyOf() },
            configProvider = { activeConfig },
            mailboxDrainer = {
                drainCalls++
                3
            },
            clockEpochSec = { currentSec },
        )

        val validTickle = PushTickleCodec.encodeBytes(testSecret, timestampSec = baseNowSec)

        // First delivery drains mailbox
        val first = assertIs<PushHandleResult.Drained>(coordinator.handlePushPayload(validTickle))
        assertEquals(3, first.messageCount)
        assertEquals(1, drainCalls)

        // Exact replay within 300s is rejected without calling mailboxDrainer
        val replay = assertIs<PushHandleResult.Rejected>(coordinator.handlePushPayload(validTickle))
        assertIs<TickleVerificationResult.DuplicateReplay>(replay.reason)
        assertEquals(1, drainCalls)

        // Tampered tickle does not trigger drain
        val bad = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".toByteArray(Charsets.US_ASCII)
        assertIs<PushHandleResult.Rejected>(coordinator.handlePushPayload(bad))
        assertEquals(1, drainCalls)

        // Cold-start (unbootstrapped config == null) defers cleanly without crashing
        activeConfig = null
        val freshTickle = PushTickleCodec.encodeBytes(testSecret, timestampSec = baseNowSec + 1L)
        assertIs<PushHandleResult.DeferredNotBootstrapped>(coordinator.handlePushPayload(freshTickle))
        assertEquals(1, drainCalls)
    }

    @Test
    fun opaqueEmptyAndBraceWakeupsDrainMailboxAndRespectColdStart() = runBlocking {
        var drainCalls = 0
        var activeConfig: RcsProvisioningConfig? = null
        var currentMs = baseNowSec * 1_000L

        val coordinator = PushSyncCoordinator(
            // Opaque LightOS wakeups carry no HMAC, so they still work even if secret isn't loaded yet
            secretProvider = { null },
            configProvider = { activeConfig },
            mailboxDrainer = {
                drainCalls++
                2
            },
            allowOpaqueEmptyWakeup = true,
            minOpaqueWakeupIntervalMs = 15_000L,
            clockMs = { currentMs },
        )

        // Cold-start `{}` returns DeferredNotBootstrapped and MUST NOT consume the cooldown window
        val deferred = assertIs<PushHandleResult.DeferredNotBootstrapped>(
            coordinator.handlePushPayload("{}".toByteArray(Charsets.US_ASCII)),
        )
        assertTrue(deferred.tickle.isOpaqueWakeup)
        assertEquals(0, deferred.tickle.flags)
        assertFalse(deferred.tickle.hasMlsWelcomePending)
        assertFalse(deferred.tickle.hasConfigRefresh)
        assertEquals(0, drainCalls)

        // Once bootstrapped (even 1s later, < 15s), `{}` immediately drains mailbox
        activeConfig = sampleConfig()
        currentMs += 1_000L
        val braceDrained = assertIs<PushHandleResult.Drained>(
            coordinator.handlePushPayload("{}".toByteArray(Charsets.US_ASCII)),
        )
        assertEquals(2, braceDrained.messageCount)
        assertTrue(braceDrained.tickle.isOpaqueWakeup)
        assertEquals(0, braceDrained.tickle.flags)
        assertTrue(braceDrained.tickle.macTrunc16.isEmpty())
        assertEquals(1, drainCalls)

        // Exact empty payload ByteArray(0) drains once cooldown has elapsed
        currentMs += 15_000L
        val emptyDrained = assertIs<PushHandleResult.Drained>(
            coordinator.handlePushPayload(ByteArray(0)),
        )
        assertEquals(2, emptyDrained.messageCount)
        assertTrue(emptyDrained.tickle.isOpaqueWakeup)
        assertEquals(0, emptyDrained.tickle.flags)
        assertEquals(2, drainCalls)

        // Trimmed ASCII `{}` surrounded by ASCII whitespace (<= 8 bytes) drains once cooldown elapses
        currentMs += 15_000L
        val paddedDrained = assertIs<PushHandleResult.Drained>(
            coordinator.handlePushPayload(" \r\n{}\t ".toByteArray(Charsets.US_ASCII)),
        )
        assertEquals(2, paddedDrained.messageCount)
        assertTrue(paddedDrained.tickle.isOpaqueWakeup)
        assertEquals(3, drainCalls)
    }

    @Test
    fun opaqueWakeupRateLimiterBlocksRapidDuplicatesAndRecoversAfterCooldown() = runBlocking {
        var drainCalls = 0
        var currentMs = baseNowSec * 1_000L

        val coordinator = PushSyncCoordinator(
            secretProvider = { testSecret.copyOf() },
            configProvider = { sampleConfig() },
            mailboxDrainer = {
                drainCalls++
                1
            },
            allowOpaqueEmptyWakeup = true,
            minOpaqueWakeupIntervalMs = 15_000L,
            clockMs = { currentMs },
        )

        // First `{}` succeeds
        assertIs<PushHandleResult.Drained>(
            coordinator.handlePushPayload("{}".toByteArray(Charsets.US_ASCII)),
        )
        assertEquals(1, drainCalls)

        // Immediate duplicate `{}` is rejected as rate-limited without draining
        val dupSameMs = assertIs<PushHandleResult.Rejected>(
            coordinator.handlePushPayload("{}".toByteArray(Charsets.US_ASCII)),
        )
        val rl1 = assertIs<TickleVerificationResult.RateLimited>(dupSameMs.reason)
        assertEquals("Opaque wakeup rate-limited", rl1.reason)
        assertEquals(1, drainCalls)

        // Empty ByteArray(0) at +14_999ms (just inside cooldown) is also rate-limited
        currentMs += 14_999L
        val dupJustBefore = assertIs<PushHandleResult.Rejected>(
            coordinator.handlePushPayload(ByteArray(0)),
        )
        val rl2 = assertIs<TickleVerificationResult.RateLimited>(dupJustBefore.reason)
        assertEquals("Opaque wakeup rate-limited", rl2.reason)
        assertEquals(1, drainCalls)

        // Authenticated 32-char HMAC tickle inside opaque cooldown is NOT throttled
        val signedTickle = PushTickleCodec.encodeBytes(
            secret = testSecret,
            timestampSec = currentMs / 1_000L,
            flags = PushTickle.FLAG_MSRP_PENDING,
        )
        val signedResult = assertIs<PushHandleResult.Drained>(
            coordinator.handlePushPayload(signedTickle),
        )
        assertFalse(signedResult.tickle.isOpaqueWakeup)
        assertTrue(signedResult.tickle.hasMsrpPending)
        assertEquals(2, drainCalls)

        // Advancing 1ms more reaches exact +15_000ms cooldown boundary -> `{}` succeeds again
        currentMs += 1L
        assertIs<PushHandleResult.Drained>(
            coordinator.handlePushPayload("{}".toByteArray(Charsets.US_ASCII)),
        )
        assertEquals(3, drainCalls)

        // Another duplicate right after the new drain is rate-limited again
        currentMs += 1_000L
        val dupAfterReset = assertIs<PushHandleResult.Rejected>(
            coordinator.handlePushPayload("{}".toByteArray(Charsets.US_ASCII)),
        )
        assertIs<TickleVerificationResult.RateLimited>(dupAfterReset.reason)
        assertEquals(3, drainCalls)
    }

    @Test
    fun opaqueWakeupDisabledRejectsBraceAndEmptyPayloads() = runBlocking {
        var drainCalls = 0
        val currentMs = baseNowSec * 1_000L

        val coordinator = PushSyncCoordinator(
            secretProvider = { testSecret.copyOf() },
            configProvider = { sampleConfig() },
            mailboxDrainer = {
                drainCalls++
                1
            },
            allowOpaqueEmptyWakeup = false,
            minOpaqueWakeupIntervalMs = 15_000L,
            clockMs = { currentMs },
        )

        for (opaque in listOf(
            "{}".toByteArray(Charsets.US_ASCII),
            ByteArray(0),
            " {} ".toByteArray(Charsets.US_ASCII),
        )) {
            val rejected = assertIs<PushHandleResult.Rejected>(coordinator.handlePushPayload(opaque))
            assertIs<TickleVerificationResult.InvalidFormat>(rejected.reason)
        }
        assertEquals(0, drainCalls)

        // Signed 32-char HMAC tickle still succeeds when opaque wakeup is disabled
        val validTickle = PushTickleCodec.encodeBytes(testSecret, timestampSec = baseNowSec)
        assertIs<PushHandleResult.Drained>(coordinator.handlePushPayload(validTickle))
        assertEquals(1, drainCalls)
    }

    @Test
    fun opaqueWakeupEnabledStillStrictlyRejectsArbitraryJsonTamperedHmacAndGarbage() = runBlocking {
        var drainCalls = 0
        var currentMs = baseNowSec * 1_000L

        val coordinator = PushSyncCoordinator(
            secretProvider = { testSecret.copyOf() },
            configProvider = { sampleConfig() },
            mailboxDrainer = {
                drainCalls++
                1
            },
            allowOpaqueEmptyWakeup = true,
            minOpaqueWakeupIntervalMs = 15_000L,
            clockMs = { currentMs },
        )

        val invalidFormatPayloads = listOf(
            "{\"a\":1}".toByteArray(Charsets.UTF_8),
            "{\"foo\":1}".toByteArray(Charsets.UTF_8),
            "   ".toByteArray(Charsets.US_ASCII), // whitespace-only non-empty
            "{ }".toByteArray(Charsets.US_ASCII), // interior whitespace
            "    {}   ".toByteArray(Charsets.US_ASCII), // 9 bytes (> 8-byte cap)
            "{}\u0000".toByteArray(Charsets.US_ASCII), // trailing NUL byte
            "[]".toByteArray(Charsets.US_ASCII),
            "null".toByteArray(Charsets.US_ASCII),
            byteArrayOf(0x00, 0xFF.toByte()), // 2-byte binary garbage
            byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte()),
            ByteArray(64) { i -> (i * 7 + 3).toByte() },
        )

        for (payload in invalidFormatPayloads) {
            currentMs += 60_000L // advance past cooldown so rejection is never masked by rate limit
            val rejected = assertIs<PushHandleResult.Rejected>(coordinator.handlePushPayload(payload))
            assertIs<TickleVerificationResult.InvalidFormat>(
                rejected.reason,
                "Expected InvalidFormat for payload of size ${payload.size}",
            )
        }

        // Tampered 32-char HMAC tickle is still strictly rejected
        currentMs += 60_000L
        val validWire = PushTickleCodec.encodeBytes(testSecret, timestampSec = currentMs / 1_000L)
        val rawFrame = Base64.getUrlDecoder().decode(validWire)
        rawFrame[rawFrame.lastIndex] = (rawFrame[rawFrame.lastIndex].toInt() xor 0xFF).toByte()
        val tamperedWire = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(rawFrame)
            .toByteArray(Charsets.US_ASCII)
        val tamperedRejected = assertIs<PushHandleResult.Rejected>(
            coordinator.handlePushPayload(tamperedWire),
        )
        assertIs<TickleVerificationResult.InvalidHmac>(tamperedRejected.reason)

        // Expired 32-char HMAC tickle (> 300s old) is still strictly rejected
        val expiredWire = PushTickleCodec.encodeBytes(
            secret = testSecret,
            timestampSec = (currentMs / 1_000L) - 301L,
        )
        val expiredRejected = assertIs<PushHandleResult.Rejected>(
            coordinator.handlePushPayload(expiredWire),
        )
        assertIs<TickleVerificationResult.ReplayWindowExceeded>(expiredRejected.reason)

        assertEquals(0, drainCalls)
    }
}
