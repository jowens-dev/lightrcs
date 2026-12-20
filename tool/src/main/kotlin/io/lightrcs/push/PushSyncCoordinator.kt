package io.lightrcs.push

import io.lightrcs.provisioning.RcsProvisioningConfig
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.KeyParameter
import java.util.Base64
import kotlin.math.abs

/**
 * Decoded and authenticated 24-byte push wakeup tickle (transmitted as 32 pure-ASCII unpadded
 * Base64url characters so it survives `EmulatorHttpServer.kt` UTF-8 text decoding without corruption).
 */
data class PushTickle(
    val version: Int,
    val flags: Int,
    val timestampSec: Long,
    val macTrunc16: ByteArray,
) {
    val hasPagerPending: Boolean get() = (flags and FLAG_PAGER_PENDING) != 0
    val hasMsrpPending: Boolean get() = (flags and FLAG_MSRP_PENDING) != 0
    val hasMlsWelcomePending: Boolean get() = (flags and FLAG_MLS_WELCOME_PENDING) != 0
    val hasConfigRefresh: Boolean get() = (flags and FLAG_CONFIG_REFRESH) != 0
    val isOpaqueWakeup: Boolean get() = version == OPAQUE_WAKEUP_VERSION && macTrunc16.isEmpty()

    override fun equals(other: Any?): Boolean =
        other is PushTickle &&
            version == other.version &&
            flags == other.flags &&
            timestampSec == other.timestampSec &&
            macTrunc16.contentEquals(other.macTrunc16)

    override fun hashCode(): Int {
        var result = version
        result = 31 * result + flags
        result = 31 * result + timestampSec.hashCode()
        result = 31 * result + macTrunc16.contentHashCode()
        return result
    }

    companion object {
        const val OPAQUE_WAKEUP_VERSION: Int = 0
        const val FLAG_PAGER_PENDING: Int = 0x01
        const val FLAG_MSRP_PENDING: Int = 0x02
        const val FLAG_MLS_WELCOME_PENDING: Int = 0x04
        const val FLAG_CONFIG_REFRESH: Int = 0x08
    }
}

sealed interface TickleVerificationResult {
    data class Valid(val tickle: PushTickle) : TickleVerificationResult
    data class InvalidFormat(val reason: String) : TickleVerificationResult
    data class InvalidVersion(val version: Int) : TickleVerificationResult
    data class ReplayWindowExceeded(val timestampSec: Long, val skewSec: Long) : TickleVerificationResult
    data object InvalidHmac : TickleVerificationResult
    data object DuplicateReplay : TickleVerificationResult
    data class RateLimited(val reason: String) : TickleVerificationResult
}

sealed interface PushHandleResult {
    data class Drained(val messageCount: Int, val tickle: PushTickle) : PushHandleResult
    data class DeferredNotBootstrapped(val tickle: PushTickle) : PushHandleResult
    data class Rejected(val reason: TickleVerificationResult) : PushHandleResult {
        constructor(reason: String) : this(TickleVerificationResult.RateLimited(reason))
    }
}

/** Pure-Kotlin codec & verifier for the 32-char pure-ASCII Base64url push tickle contract (Spec §2.5). */
object PushTickleCodec {
    const val PROTOCOL_VERSION: Int = 0x01
    const val RAW_FRAME_BYTES: Int = 24
    const val HEADER_BYTES: Int = 8
    const val MAC_TRUNC_BYTES: Int = 16
    const val WIRE_BASE64URL_LENGTH: Int = 32
    const val MIN_SECRET_BYTES: Int = 16
    const val DEFAULT_REPLAY_WINDOW_SEC: Long = 300L
    const val MAX_UINT48_TIMESTAMP: Long = 0x0000_FFFF_FFFF_FFFFL

    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    /**
     * Encodes `version(1B=0x01) || flags(1B) || timestampSec(6B BE) || hmacSha256Trunc16B`
     * into strictly 32 pure-ASCII unpadded Base64url characters (`[A-Za-z0-9_-]{32}`).
     */
    fun encodeString(
        secret: ByteArray,
        timestampSec: Long,
        flags: Int = PushTickle.FLAG_PAGER_PENDING,
        version: Int = PROTOCOL_VERSION,
    ): String {
        require(secret.size >= MIN_SECRET_BYTES) {
            "Push tickle HMAC secret must be at least $MIN_SECRET_BYTES bytes"
        }
        require(version in 0..0xFF) { "Invalid tickle version: $version" }
        require(flags in 0..0xFF) { "Invalid tickle flags: $flags" }
        require(timestampSec in 0L..MAX_UINT48_TIMESTAMP) {
            "Timestamp out of 48-bit unsigned range: $timestampSec"
        }

        val frame = ByteArray(RAW_FRAME_BYTES)
        frame[0] = version.toByte()
        frame[1] = flags.toByte()
        frame[2] = ((timestampSec ushr 40) and 0xFF).toByte()
        frame[3] = ((timestampSec ushr 32) and 0xFF).toByte()
        frame[4] = ((timestampSec ushr 24) and 0xFF).toByte()
        frame[5] = ((timestampSec ushr 16) and 0xFF).toByte()
        frame[6] = ((timestampSec ushr 8) and 0xFF).toByte()
        frame[7] = (timestampSec and 0xFF).toByte()

        val mac = computeTruncatedHmacSha256(secret, frame, 0, HEADER_BYTES)
        System.arraycopy(mac, 0, frame, HEADER_BYTES, MAC_TRUNC_BYTES)

        val encoded = encoder.encodeToString(frame)
        check(encoded.length == WIRE_BASE64URL_LENGTH) {
            "Expected $WIRE_BASE64URL_LENGTH Base64url chars, produced ${encoded.length}"
        }
        return encoded
    }

    fun encodeBytes(
        secret: ByteArray,
        timestampSec: Long,
        flags: Int = PushTickle.FLAG_PAGER_PENDING,
        version: Int = PROTOCOL_VERSION,
    ): ByteArray = encodeString(secret, timestampSec, flags, version).toByteArray(Charsets.US_ASCII)

    /**
     * Strictly validates the 32-byte pure-ASCII Base64url wire payload, verifies the `±300 s`
     * replay window, and checks the 16-byte truncated HMAC-SHA256 in constant time.
     */
    fun verify(
        rawPayload: ByteArray,
        secret: ByteArray,
        nowEpochSec: Long,
        maxSkewSec: Long = DEFAULT_REPLAY_WINDOW_SEC,
    ): TickleVerificationResult {
        if (secret.size < MIN_SECRET_BYTES) {
            return TickleVerificationResult.InvalidHmac
        }
        if (rawPayload.size != WIRE_BASE64URL_LENGTH) {
            return TickleVerificationResult.InvalidFormat(
                "Expected exact $WIRE_BASE64URL_LENGTH-byte ASCII Base64url tickle, got ${rawPayload.size} bytes",
            )
        }
        for (i in rawPayload.indices) {
            if (!isBase64UrlAsciiChar(rawPayload[i])) {
                return TickleVerificationResult.InvalidFormat(
                    "Invalid non-Base64url ASCII byte at index $i",
                )
            }
        }

        val decoded = try {
            decoder.decode(rawPayload)
        } catch (_: IllegalArgumentException) {
            return TickleVerificationResult.InvalidFormat("Base64url decoding failed")
        }
        if (decoded.size != RAW_FRAME_BYTES) {
            return TickleVerificationResult.InvalidFormat(
                "Decoded tickle frame must be $RAW_FRAME_BYTES bytes, got ${decoded.size}",
            )
        }

        val version = decoded[0].toInt() and 0xFF
        if (version != PROTOCOL_VERSION) {
            return TickleVerificationResult.InvalidVersion(version)
        }
        val flags = decoded[1].toInt() and 0xFF
        val timestampSec =
            ((decoded[2].toLong() and 0xFFL) shl 40) or
                ((decoded[3].toLong() and 0xFFL) shl 32) or
                ((decoded[4].toLong() and 0xFFL) shl 24) or
                ((decoded[5].toLong() and 0xFFL) shl 16) or
                ((decoded[6].toLong() and 0xFFL) shl 8) or
                (decoded[7].toLong() and 0xFFL)

        // Verify constant-time HMAC BEFORE reporting timestamp skew or accepting replay.
        val expectedMac = computeTruncatedHmacSha256(secret, decoded, 0, HEADER_BYTES)
        val receivedMac = decoded.copyOfRange(HEADER_BYTES, RAW_FRAME_BYTES)
        if (!constantTimeEquals(expectedMac, receivedMac)) {
            return TickleVerificationResult.InvalidHmac
        }

        val skew = abs(nowEpochSec - timestampSec)
        if (skew > maxSkewSec) {
            return TickleVerificationResult.ReplayWindowExceeded(timestampSec, skew)
        }

        return TickleVerificationResult.Valid(
            PushTickle(
                version = version,
                flags = flags,
                timestampSec = timestampSec,
                macTrunc16 = receivedMac,
            ),
        )
    }

    internal fun computeTruncatedHmacSha256(
        secret: ByteArray,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): ByteArray {
        val hmac = HMac(SHA256Digest())
        hmac.init(KeyParameter(secret))
        hmac.update(data, offset, length)
        val fullMac = ByteArray(hmac.macSize)
        hmac.doFinal(fullMac, 0)
        return fullMac.copyOf(MAC_TRUNC_BYTES)
    }

    internal fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    private fun isBase64UrlAsciiChar(b: Byte): Boolean {
        val c = b.toInt() and 0xFF
        return (c in 'A'.code..'Z'.code) ||
            (c in 'a'.code..'z'.code) ||
            (c in '0'.code..'9'.code) ||
            c == '-'.code ||
            c == '_'.code
    }
}

/**
 * Coordinates warm-process push wakeup validation and serialized `/mailbox/drain` execution.
 *
 * Lifecycle invariant (Spec §2.5):
 * Holds ZERO references to Android `Activity` or Activity-backed `SealedLightContext`.
 * On cold start (before `rcs-bootstrap` populates the app-backed runtime), cleanly returns
 * [PushHandleResult.DeferredNotBootstrapped] so `@LightJob("rcs-periodic-sync")` drains
 * unconditionally on the next maintenance window.
 */
class PushSyncCoordinator(
    private val secretProvider: suspend () -> ByteArray?,
    private val configProvider: suspend () -> RcsProvisioningConfig?,
    private val mailboxDrainer: suspend (RcsProvisioningConfig) -> Int,
    private val replayWindowSec: Long = PushTickleCodec.DEFAULT_REPLAY_WINDOW_SEC,
    private val clockEpochSec: (() -> Long)? = null,
    private val maxReplayCacheSize: Int = 512,
    private val allowOpaqueEmptyWakeup: Boolean = true,
    private val minOpaqueWakeupIntervalMs: Long = DEFAULT_MIN_OPAQUE_WAKEUP_INTERVAL_MS,
    private val clockMs: () -> Long = {
        clockEpochSec?.invoke()?.times(1_000L) ?: System.currentTimeMillis()
    },
) {
    init {
        require(minOpaqueWakeupIntervalMs >= 0L) {
            "minOpaqueWakeupIntervalMs must be >= 0, got $minOpaqueWakeupIntervalMs"
        }
    }

    private val syncMutex = Mutex()
    private val replayCacheMutex = Mutex()
    private val seenTickleMacs = LinkedHashMap<String, Long>()
    private var lastOpaqueWakeupAcceptedMs: Long? = null

    suspend fun handlePushPayload(rawPayload: ByteArray): PushHandleResult {
        // Rate-limited wakeup-only fallback for LightOS production UnifiedPush gateway
        // (lightphone/light-sdk#243), which strips payloads down to `{}` or empty bytes.
        // Strictly disjoint from 32-char ASCII Base64url HMAC tickles and carries zero metadata.
        if (allowOpaqueEmptyWakeup && isOpaqueEmptyWakeup(rawPayload)) {
            return handleOpaqueEmptyWakeup()
        }

        val secret = secretProvider()
            ?: return PushHandleResult.Rejected(TickleVerificationResult.InvalidHmac)

        val nowSec = currentEpochSec()
        val verification = try {
            PushTickleCodec.verify(
                rawPayload = rawPayload,
                secret = secret,
                nowEpochSec = nowSec,
                maxSkewSec = replayWindowSec,
            )
        } finally {
            secret.fill(0)
        }

        if (verification !is TickleVerificationResult.Valid) {
            return PushHandleResult.Rejected(verification)
        }

        val tickle = verification.tickle
        val macKey = tickle.macTrunc16.joinToString(separator = "") { "%02x".format(it.toInt() and 0xFF) }
        val isDuplicate = replayCacheMutex.withLock {
            pruneExpiredReplaysLocked(nowSec)
            if (seenTickleMacs.containsKey(macKey)) {
                true
            } else {
                if (seenTickleMacs.size >= maxReplayCacheSize) {
                    val oldest = seenTickleMacs.keys.firstOrNull()
                    if (oldest != null) seenTickleMacs.remove(oldest)
                }
                seenTickleMacs[macKey] = tickle.timestampSec
                false
            }
        }
        if (isDuplicate) {
            return PushHandleResult.Rejected(TickleVerificationResult.DuplicateReplay)
        }

        return syncMutex.withLock {
            val config = configProvider()
                ?: return@withLock PushHandleResult.DeferredNotBootstrapped(tickle)
            val drainedCount = mailboxDrainer(config)
            PushHandleResult.Drained(messageCount = drainedCount, tickle = tickle)
        }
    }

    private suspend fun handleOpaqueEmptyWakeup(): PushHandleResult = syncMutex.withLock {
        val nowMs = clockMs()
        val lastMs = lastOpaqueWakeupAcceptedMs
        if (lastMs != null && minOpaqueWakeupIntervalMs > 0L) {
            val elapsedMs = nowMs - lastMs
            if (elapsedMs in 0L until minOpaqueWakeupIntervalMs) {
                return@withLock PushHandleResult.Rejected(OPAQUE_WAKEUP_RATE_LIMITED_REASON)
            }
        }

        val opaqueTickle = PushTickle(
            version = PushTickle.OPAQUE_WAKEUP_VERSION,
            flags = 0,
            timestampSec = nowMs / 1_000L,
            macTrunc16 = ByteArray(0),
        )
        val config = configProvider()
            ?: return@withLock PushHandleResult.DeferredNotBootstrapped(opaqueTickle)

        val drainedCount = mailboxDrainer(config)
        lastOpaqueWakeupAcceptedMs = nowMs
        PushHandleResult.Drained(messageCount = drainedCount, tickle = opaqueTickle)
    }

    private fun currentEpochSec(): Long = clockEpochSec?.invoke() ?: (clockMs() / 1_000L)

    private fun pruneExpiredReplaysLocked(nowSec: Long) {
        val iter = seenTickleMacs.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            if (abs(nowSec - entry.value) > replayWindowSec) {
                iter.remove()
            }
        }
    }

    companion object {
        const val DEFAULT_MIN_OPAQUE_WAKEUP_INTERVAL_MS: Long = 15_000L
        const val MAX_OPAQUE_WAKEUP_BYTES: Int = 8
        const val OPAQUE_WAKEUP_RATE_LIMITED_REASON: String = "Opaque wakeup rate-limited"

        /**
         * Recognizes ONLY an exact empty payload (`0` bytes) OR ASCII `"{}"` (`0x7b 0x7d`)
         * optionally surrounded by ASCII whitespace (` `, `\t`, `\r`, `\n`) within [MAX_OPAQUE_WAKEUP_BYTES].
         * All other payloads (whitespace-only, `{ }`, arbitrary JSON, NUL bytes, binary garbage,
         * and 32-char tickles) return `false`.
         */
        internal fun isOpaqueEmptyWakeup(rawPayload: ByteArray): Boolean {
            if (rawPayload.isEmpty()) return true
            if (rawPayload.size > MAX_OPAQUE_WAKEUP_BYTES) return false

            var start = 0
            var end = rawPayload.size - 1
            while (start <= end && isAsciiWhitespace(rawPayload[start])) {
                start++
            }
            while (end >= start && isAsciiWhitespace(rawPayload[end])) {
                end--
            }
            return (end - start + 1) == 2 &&
                rawPayload[start] == '{'.code.toByte() &&
                rawPayload[end] == '}'.code.toByte()
        }

        private fun isAsciiWhitespace(b: Byte): Boolean = when (b.toInt() and 0xFF) {
            0x20, // ' '
            0x09, // '\t'
            0x0A, // '\n'
            0x0D, // '\r'
            -> true
            else -> false
        }
    }
}
