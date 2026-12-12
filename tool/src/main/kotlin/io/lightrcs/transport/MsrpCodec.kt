package io.lightrcs.transport

import java.io.ByteArrayOutputStream
import java.util.TreeMap
import java.util.UUID

enum class MsrpContinuation(val symbol: Char) {
    MORE('+'),
    COMPLETE('$'),
    ABORT('#'),
    ;

    companion object {
        fun fromChar(c: Char): MsrpContinuation? = entries.firstOrNull { it.symbol == c }
    }
}

/**
 * RFC 4975 Byte-Range (`start-end/total`), where `-1L` represents the `*` wildcard.
 */
data class MsrpByteRange(
    val start: Long,
    val end: Long,
    val total: Long,
) {
    fun format(): String {
        val endStr = if (end < 0L) "*" else end.toString()
        val totalStr = if (total < 0L) "*" else total.toString()
        return "$start-$endStr/$totalStr"
    }

    companion object {
        fun parse(raw: String): MsrpByteRange? {
            val trimmed = raw.trim()
            val slashIdx = trimmed.indexOf('/')
            if (slashIdx <= 0 || slashIdx == trimmed.lastIndex) return null
            val rangePart = trimmed.substring(0, slashIdx)
            val totalPart = trimmed.substring(slashIdx + 1)
            val dashIdx = rangePart.indexOf('-')
            if (dashIdx <= 0 || dashIdx == rangePart.lastIndex) return null

            val start = rangePart.substring(0, dashIdx).toLongOrNull() ?: return null
            val endStr = rangePart.substring(dashIdx + 1)
            val end = if (endStr == "*") -1L else (endStr.toLongOrNull() ?: return null)
            val total = if (totalPart == "*") -1L else (totalPart.toLongOrNull() ?: return null)

            if (start < 1L) return null
            // RFC 4975 permits 1-0/0 for empty SEND payloads.
            val isZeroLength = (start == 1L && end == 0L && (total == 0L || total == -1L))
            if (!isZeroLength) {
                if (end != -1L && end < start) return null
                if (total != -1L && total < 0L) return null
                if (end != -1L && total != -1L && end > total) return null
            }
            return MsrpByteRange(start = start, end = end, total = total)
        }
    }
}

sealed interface MsrpFrame {
    val transactionId: String
    val headers: Map<String, String>
    val continuation: MsrpContinuation

    fun header(name: String): String? =
        headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
}

data class MsrpRequest(
    override val transactionId: String,
    val method: String,
    override val headers: Map<String, String>,
    val body: ByteArray = ByteArray(0),
    override val continuation: MsrpContinuation = MsrpContinuation.COMPLETE,
) : MsrpFrame {
    override fun equals(other: Any?): Boolean =
        other is MsrpRequest &&
            transactionId == other.transactionId &&
            method == other.method &&
            headers == other.headers &&
            body.contentEquals(other.body) &&
            continuation == other.continuation

    override fun hashCode(): Int {
        var result = transactionId.hashCode()
        result = 31 * result + method.hashCode()
        result = 31 * result + headers.hashCode()
        result = 31 * result + body.contentHashCode()
        result = 31 * result + continuation.hashCode()
        return result
    }
}

data class MsrpResponse(
    override val transactionId: String,
    val statusCode: Int,
    val comment: String = "OK",
    override val headers: Map<String, String>,
    override val continuation: MsrpContinuation = MsrpContinuation.COMPLETE,
) : MsrpFrame

sealed interface MsrpParseResult {
    data class Ok(val frame: MsrpFrame, val bytesConsumed: Int) : MsrpParseResult
    data object Incomplete : MsrpParseResult
    data class Malformed(val reason: String) : MsrpParseResult
}

/**
 * Pure-Kotlin RFC 4975 MSRP frame parser, serializer, and chunker.
 * Strictly binary-safe for opaque MLS ciphertexts and CPIM payloads, with hard memory bounds.
 */
object MsrpCodec {
    const val MAX_HEADER_SECTION_BYTES: Int = 16 * 1024
    const val MAX_CHUNK_BODY_BYTES: Int = 256 * 1024
    const val MAX_REASSEMBLED_MESSAGE_BYTES: Int = 2 * 1024 * 1024
    const val MAX_HEADER_COUNT: Int = 64
    const val DEFAULT_CHUNK_SIZE: Int = 2_048

    private val CRLF = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
    private val DOUBLE_CRLF = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
    private val TX_ID_REGEX = Regex("""^[A-Za-z0-9.+%-]{1,64}$""")
    private val METHOD_REGEX = Regex("""^[A-Z]{2,32}$""")

    fun parse(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset): MsrpParseResult {
        return try {
            parseInternal(bytes, offset, length)
        } catch (t: Throwable) {
            MsrpParseResult.Malformed("Unexpected MSRP parse error: ${t.message}")
        }
    }

    private fun parseInternal(bytes: ByteArray, offset: Int, length: Int): MsrpParseResult {
        if (offset < 0 || length < 0 || offset + length > bytes.size) {
            return MsrpParseResult.Malformed("Invalid MSRP buffer bounds")
        }
        val end = offset + length
        if (length == 0) return MsrpParseResult.Incomplete

        val startLineEnd = SipCodec.indexOfSequence(bytes, CRLF, offset, minOf(end, offset + 512))
        if (startLineEnd < 0) {
            return if (length > 512) {
                MsrpParseResult.Malformed("MSRP start line exceeds 512 bytes")
            } else {
                MsrpParseResult.Incomplete
            }
        }

        val startLine = String(bytes, offset, startLineEnd - offset, Charsets.ISO_8859_1)
        val firstSpace = startLine.indexOf(' ')
        if (firstSpace != 4 || !startLine.startsWith("MSRP ")) {
            return MsrpParseResult.Malformed("MSRP frame must start with 'MSRP '")
        }
        val afterPrefix = startLine.substring(5)
        val secondSpace = afterPrefix.indexOf(' ')
        if (secondSpace <= 0 || secondSpace == afterPrefix.lastIndex) {
            return MsrpParseResult.Malformed("Malformed MSRP start line: '$startLine'")
        }
        val txId = afterPrefix.substring(0, secondSpace)
        if (!TX_ID_REGEX.matches(txId)) {
            return MsrpParseResult.Malformed("Invalid MSRP transaction ID: '$txId'")
        }
        val tail = afterPrefix.substring(secondSpace + 1)

        val statusCode: Int?
        val comment: String?
        val method: String?
        val maybeStatus = tail.substringBefore(' ').toIntOrNull()
        if (maybeStatus != null && tail.substringBefore(' ').length == 3 && maybeStatus in 100..699) {
            statusCode = maybeStatus
            comment = tail.substringAfter(' ', missingDelimiterValue = "").trim()
            method = null
        } else {
            val cleanMethod = tail.trim()
            if (!METHOD_REGEX.matches(cleanMethod)) {
                return MsrpParseResult.Malformed("Invalid MSRP method: '$cleanMethod'")
            }
            method = cleanMethod
            statusCode = null
            comment = null
        }

        val endMarkerPrefix = "-------$txId".toByteArray(Charsets.US_ASCII)
        val maxFrameEnd = minOf(end, offset + MAX_HEADER_SECTION_BYTES + MAX_CHUNK_BODY_BYTES + 128)
        val headersStart = startLineEnd + 2

        // Locate the closing boundary `-------<txId>[+$#]\r\n` starting on a line boundary.
        var markerIdx = -1
        var searchFrom = headersStart
        while (searchFrom < maxFrameEnd) {
            val idx = SipCodec.indexOfSequence(bytes, endMarkerPrefix, searchFrom, maxFrameEnd)
            if (idx < 0) break
            val flagIdx = idx + endMarkerPrefix.size
            if (flagIdx + 2 < end) {
                val atLineStart = idx == headersStart ||
                    (idx >= headersStart + 2 && bytes[idx - 2] == '\r'.code.toByte() && bytes[idx - 1] == '\n'.code.toByte())
                val flagChar = bytes[flagIdx].toInt().toChar()
                val validFlag = MsrpContinuation.fromChar(flagChar) != null
                val endsWithCrLf = bytes[flagIdx + 1] == '\r'.code.toByte() && bytes[flagIdx + 2] == '\n'.code.toByte()
                if (atLineStart && validFlag && endsWithCrLf) {
                    markerIdx = idx
                    break
                }
            }
            searchFrom = idx + 1
        }

        if (markerIdx < 0) {
            val available = end - offset
            return if (available > MAX_HEADER_SECTION_BYTES + MAX_CHUNK_BODY_BYTES + 128) {
                MsrpParseResult.Malformed("MSRP frame exceeds maximum bounded frame size")
            } else {
                MsrpParseResult.Incomplete
            }
        }

        val flagChar = bytes[markerIdx + endMarkerPrefix.size].toInt().toChar()
        val continuation = MsrpContinuation.fromChar(flagChar)
            ?: return MsrpParseResult.Malformed("Invalid MSRP continuation flag '$flagChar'")
        val frameEnd = markerIdx + endMarkerPrefix.size + 3

        // Determine header vs body boundary.
        val headerBodySep = SipCodec.indexOfSequence(bytes, DOUBLE_CRLF, headersStart, markerIdx)
        val headerEnd: Int
        val body: ByteArray
        if (headerBodySep >= 0) {
            headerEnd = headerBodySep
            val bodyStart = headerBodySep + DOUBLE_CRLF.size
            // RFC 4975 inserts a single CRLF between body and end-line.
            val bodyEnd = if (markerIdx >= bodyStart + 2 &&
                bytes[markerIdx - 2] == '\r'.code.toByte() &&
                bytes[markerIdx - 1] == '\n'.code.toByte()
            ) {
                markerIdx - 2
            } else {
                markerIdx
            }
            val bodyLen = bodyEnd - bodyStart
            if (bodyLen < 0 || bodyLen > MAX_CHUNK_BODY_BYTES) {
                return MsrpParseResult.Malformed("MSRP chunk body size out of bounds: $bodyLen")
            }
            body = if (bodyLen == 0) ByteArray(0) else bytes.copyOfRange(bodyStart, bodyEnd)
        } else {
            headerEnd = if (markerIdx >= headersStart + 2 &&
                bytes[markerIdx - 2] == '\r'.code.toByte() &&
                bytes[markerIdx - 1] == '\n'.code.toByte()
            ) {
                markerIdx - 2
            } else {
                markerIdx
            }
            body = ByteArray(0)
        }

        if (headerEnd - headersStart > MAX_HEADER_SECTION_BYTES) {
            return MsrpParseResult.Malformed("MSRP headers exceed $MAX_HEADER_SECTION_BYTES bytes")
        }

        val headers = LinkedHashMap<String, String>()
        if (headerEnd > headersStart) {
            val headerBlock = String(bytes, headersStart, headerEnd - headersStart, Charsets.ISO_8859_1)
            val lines = headerBlock.split("\r\n")
            if (lines.size > MAX_HEADER_COUNT) {
                return MsrpParseResult.Malformed("MSRP header count exceeds $MAX_HEADER_COUNT")
            }
            for (line in lines) {
                if (line.isEmpty()) continue
                val colon = line.indexOf(':')
                if (colon <= 0) {
                    return MsrpParseResult.Malformed("Malformed MSRP header line: '$line'")
                }
                val hName = line.substring(0, colon).trim()
                val hVal = line.substring(colon + 1).trim()
                if (hName.isEmpty() || hName.contains('\r') || hName.contains('\n')) {
                    return MsrpParseResult.Malformed("Invalid MSRP header name")
                }
                headers[hName] = hVal
            }
        }

        // Validate Byte-Range header syntax when present.
        headers.entries.firstOrNull { it.key.equals("Byte-Range", ignoreCase = true) }?.value?.let { br ->
            if (MsrpByteRange.parse(br) == null) {
                return MsrpParseResult.Malformed("Invalid MSRP Byte-Range header: '$br'")
            }
        }

        val frame: MsrpFrame = if (statusCode != null) {
            MsrpResponse(
                transactionId = txId,
                statusCode = statusCode,
                comment = comment ?: "OK",
                headers = headers,
                continuation = continuation,
            )
        } else {
            MsrpRequest(
                transactionId = txId,
                method = method!!,
                headers = headers,
                body = body,
                continuation = continuation,
            )
        }

        return MsrpParseResult.Ok(frame = frame, bytesConsumed = frameEnd - offset)
    }

    fun serialize(frame: MsrpFrame): ByteArray {
        require(TX_ID_REGEX.matches(frame.transactionId)) {
            "Invalid MSRP transaction ID: '${frame.transactionId}'"
        }
        val out = ByteArrayOutputStream(256)
        val startLine = when (frame) {
            is MsrpRequest -> "MSRP ${frame.transactionId} ${frame.method}\r\n"
            is MsrpResponse -> "MSRP ${frame.transactionId} ${frame.statusCode} ${frame.comment}\r\n"
        }
        out.write(startLine.toByteArray(Charsets.ISO_8859_1))

        var contentTypeHeader: Pair<String, String>? = null
        for ((name, value) in frame.headers) {
            require(!name.contains('\r') && !name.contains('\n') && !value.contains('\r') && !value.contains('\n')) {
                "CR/LF forbidden in MSRP headers"
            }
            if (name.equals("Content-Type", ignoreCase = true)) {
                contentTypeHeader = name to value
            } else {
                out.write("$name: $value\r\n".toByteArray(Charsets.ISO_8859_1))
            }
        }

        if (frame is MsrpRequest && (frame.body.isNotEmpty() || contentTypeHeader != null)) {
            if (contentTypeHeader != null) {
                out.write("${contentTypeHeader.first}: ${contentTypeHeader.second}\r\n".toByteArray(Charsets.ISO_8859_1))
            }
            out.write(CRLF)
            out.write(frame.body)
            out.write(CRLF)
        }
        out.write("-------${frame.transactionId}${frame.continuation.symbol}\r\n".toByteArray(Charsets.US_ASCII))
        return out.toByteArray()
    }

    /**
     * Splits [payload] into RFC 4975 MSRP `SEND` chunks of at most [chunkSize] bytes with
     * 1-based `Byte-Range: start-end/total` headers, `+` / `$` continuation flags, and
     * optional [extraHeaders] (e.g. `X-LightRCS-Group-Id`, `X-LightRCS-Delivery`).
     */
    fun chunkPayload(
        messageId: String,
        toPath: String,
        fromPath: String,
        contentType: String,
        payload: ByteArray,
        chunkSize: Int = DEFAULT_CHUNK_SIZE,
        txIdGenerator: () -> String = { newTransactionId() },
        extraHeaders: Map<String, String> = emptyMap(),
    ): List<MsrpRequest> {
        require(chunkSize in 1..MAX_CHUNK_BODY_BYTES) { "Invalid MSRP chunk size: $chunkSize" }
        require(payload.size <= MAX_REASSEMBLED_MESSAGE_BYTES) {
            "Payload size ${payload.size} exceeds MSRP cap ($MAX_REASSEMBLED_MESSAGE_BYTES)"
        }
        val reservedNames = setOf("to-path", "from-path", "message-id", "byte-range", "content-type")
        val sanitizedExtra = LinkedHashMap<String, String>()
        for ((k, v) in extraHeaders) {
            val cleanKey = k.trim()
            if (cleanKey.isEmpty() || cleanKey.lowercase() in reservedNames) continue
            require(!cleanKey.contains('\r') && !cleanKey.contains('\n') && !v.contains('\r') && !v.contains('\n')) {
                "CR/LF forbidden in MSRP extra headers"
            }
            sanitizedExtra[cleanKey] = v
        }

        fun buildHeaders(byteRange: String): LinkedHashMap<String, String> {
            val headers = linkedMapOf(
                "To-Path" to toPath,
                "From-Path" to fromPath,
                "Message-ID" to messageId,
                "Byte-Range" to byteRange,
            )
            headers.putAll(sanitizedExtra)
            headers["Content-Type"] = contentType
            return headers
        }

        if (payload.isEmpty()) {
            return listOf(
                MsrpRequest(
                    transactionId = txIdGenerator(),
                    method = "SEND",
                    headers = buildHeaders("1-0/0"),
                    body = ByteArray(0),
                    continuation = MsrpContinuation.COMPLETE,
                ),
            )
        }

        val total = payload.size.toLong()
        val chunks = mutableListOf<MsrpRequest>()
        var offset = 0
        while (offset < payload.size) {
            val endExclusive = minOf(offset + chunkSize, payload.size)
            val slice = payload.copyOfRange(offset, endExclusive)
            val startOneBased = offset.toLong() + 1L
            val endOneBased = endExclusive.toLong()
            val isLast = endExclusive == payload.size
            chunks.add(
                MsrpRequest(
                    transactionId = txIdGenerator(),
                    method = "SEND",
                    headers = buildHeaders("$startOneBased-$endOneBased/$total"),
                    body = slice,
                    continuation = if (isLast) MsrpContinuation.COMPLETE else MsrpContinuation.MORE,
                ),
            )
            offset = endExclusive
        }
        return chunks
    }

    fun buildResponseFor(
        request: MsrpRequest,
        statusCode: Int = 200,
        comment: String = "OK",
    ): MsrpResponse {
        val headers = LinkedHashMap<String, String>()
        request.header("From-Path")?.let { headers["To-Path"] = it }
        request.header("To-Path")?.let { headers["From-Path"] = it }
        return MsrpResponse(
            transactionId = request.transactionId,
            statusCode = statusCode,
            comment = comment,
            headers = headers,
            continuation = MsrpContinuation.COMPLETE,
        )
    }

    fun newTransactionId(): String = UUID.randomUUID().toString().replace("-", "").take(12)
}

sealed interface MsrpReassemblyResult {
    data class InProgress(val messageId: String, val receivedBytes: Long) : MsrpReassemblyResult
    data class Completed(
        val messageId: String,
        val contentType: String,
        val payload: ByteArray,
    ) : MsrpReassemblyResult {
        override fun equals(other: Any?): Boolean =
            other is Completed &&
                messageId == other.messageId &&
                contentType == other.contentType &&
                payload.contentEquals(other.payload)

        override fun hashCode(): Int {
            var result = messageId.hashCode()
            result = 31 * result + contentType.hashCode()
            result = 31 * result + payload.contentHashCode()
            return result
        }
    }

    data class Aborted(val messageId: String) : MsrpReassemblyResult
    data class Rejected(val reason: String) : MsrpReassemblyResult
}

/**
 * Out-of-order RFC 4975 multi-chunk MSRP reassembler with bounded memory and overlap defense.
 * Does NOT pre-allocate `total` bytes until contiguous coverage `[1..total]` is proven.
 */
class MsrpChunkReassembler(
    private val maxMessageBytes: Int = MsrpCodec.MAX_REASSEMBLED_MESSAGE_BYTES,
    private val maxActiveAssemblies: Int = 64,
) {
    private class AssemblyState(
        var contentType: String,
        var expectedTotal: Long,
        var sawFinalFlag: Boolean = false,
        val chunks: TreeMap<Long, ByteArray> = TreeMap(),
        var receivedBytes: Long = 0L,
    )

    private val active = LinkedHashMap<String, AssemblyState>()

    fun accept(request: MsrpRequest): MsrpReassemblyResult {
        if (!request.method.equals("SEND", ignoreCase = true)) {
            return MsrpReassemblyResult.Rejected("Only MSRP SEND requests are reassembled")
        }
        val messageId = request.header("Message-ID")?.trim()?.takeIf { it.isNotEmpty() }
            ?: return MsrpReassemblyResult.Rejected("MSRP SEND missing Message-ID")

        if (request.continuation == MsrpContinuation.ABORT) {
            active.remove(messageId)
            return MsrpReassemblyResult.Aborted(messageId)
        }

        val rawRange = request.header("Byte-Range")
            ?: return MsrpReassemblyResult.Rejected("MSRP SEND missing Byte-Range")
        val range = MsrpByteRange.parse(rawRange)
            ?: return MsrpReassemblyResult.Rejected("Invalid MSRP Byte-Range '$rawRange'")

        val contentType = request.header("Content-Type")?.trim()?.takeIf { it.isNotEmpty() }
            ?: "application/octet-stream"

        // Empty single-frame message (1-0/0)
        if (range.start == 1L && range.end == 0L && request.body.isEmpty() && request.continuation == MsrpContinuation.COMPLETE) {
            active.remove(messageId)
            return MsrpReassemblyResult.Completed(messageId, contentType, ByteArray(0))
        }

        val effectiveEnd = if (range.end >= 0L) range.end else (range.start + request.body.size.toLong() - 1L)
        if (request.body.isEmpty() || effectiveEnd < range.start) {
            return MsrpReassemblyResult.Rejected("MSRP chunk body is empty or inconsistent with Byte-Range")
        }
        val expectedChunkLen = effectiveEnd - range.start + 1L
        if (request.body.size.toLong() != expectedChunkLen) {
            return MsrpReassemblyResult.Rejected(
                "MSRP chunk body length (${request.body.size}) does not match Byte-Range span ($expectedChunkLen)",
            )
        }
        if (effectiveEnd > maxMessageBytes.toLong()) {
            active.remove(messageId)
            return MsrpReassemblyResult.Rejected("MSRP Byte-Range end exceeds $maxMessageBytes-byte limit")
        }
        if (range.total > maxMessageBytes.toLong()) {
            active.remove(messageId)
            return MsrpReassemblyResult.Rejected("MSRP declared total (${range.total}) exceeds $maxMessageBytes-byte limit")
        }

        val state = active[messageId] ?: run {
            if (active.size >= maxActiveAssemblies) {
                val oldestKey = active.keys.firstOrNull()
                if (oldestKey != null) active.remove(oldestKey)
            }
            AssemblyState(contentType = contentType, expectedTotal = range.total).also {
                active[messageId] = it
            }
        }

        if (range.total >= 0L) {
            if (state.expectedTotal >= 0L && state.expectedTotal != range.total) {
                active.remove(messageId)
                return MsrpReassemblyResult.Rejected("Conflicting MSRP Byte-Range totals for Message-ID=$messageId")
            }
            state.expectedTotal = range.total
        }
        if (request.continuation == MsrpContinuation.COMPLETE) {
            state.sawFinalFlag = true
            if (state.expectedTotal < 0L) {
                state.expectedTotal = effectiveEnd
            } else if (effectiveEnd > state.expectedTotal) {
                active.remove(messageId)
                return MsrpReassemblyResult.Rejected("Final MSRP chunk exceeds declared total")
            }
        }

        // Check duplicate or conflicting overlaps against neighbors in the TreeMap.
        val floor = state.chunks.floorEntry(range.start)
        if (floor != null) {
            val floorEnd = floor.key + floor.value.size.toLong() - 1L
            if (floor.key == range.start && floor.value.contentEquals(request.body)) {
                // Idempotent duplicate chunk retransmission.
                return checkCompletion(messageId, state)
            }
            if (floorEnd >= range.start) {
                active.remove(messageId)
                return MsrpReassemblyResult.Rejected("Overlapping MSRP Byte-Range chunk for Message-ID=$messageId")
            }
        }
        val ceiling = state.chunks.ceilingEntry(range.start)
        if (ceiling != null && effectiveEnd >= ceiling.key) {
            active.remove(messageId)
            return MsrpReassemblyResult.Rejected("Overlapping MSRP Byte-Range chunk for Message-ID=$messageId")
        }

        if (state.receivedBytes + request.body.size.toLong() > maxMessageBytes.toLong()) {
            active.remove(messageId)
            return MsrpReassemblyResult.Rejected("Accumulated MSRP bytes exceed $maxMessageBytes-byte limit")
        }

        state.chunks[range.start] = request.body.copyOf()
        state.receivedBytes += request.body.size.toLong()
        return checkCompletion(messageId, state)
    }

    private fun checkCompletion(messageId: String, state: AssemblyState): MsrpReassemblyResult {
        val total = state.expectedTotal
        if (total < 0L || state.receivedBytes != total) {
            return MsrpReassemblyResult.InProgress(messageId, state.receivedBytes)
        }
        // Verify exact contiguous coverage [1..total].
        var cursor = 1L
        for ((start, chunk) in state.chunks) {
            if (start != cursor) {
                return MsrpReassemblyResult.InProgress(messageId, state.receivedBytes)
            }
            cursor += chunk.size.toLong()
        }
        if (cursor - 1L != total) {
            return MsrpReassemblyResult.InProgress(messageId, state.receivedBytes)
        }

        val assembled = ByteArray(total.toInt())
        var outOffset = 0
        for ((_, chunk) in state.chunks) {
            System.arraycopy(chunk, 0, assembled, outOffset, chunk.size)
            outOffset += chunk.size
        }
        active.remove(messageId)
        return MsrpReassemblyResult.Completed(
            messageId = messageId,
            contentType = state.contentType,
            payload = assembled,
        )
    }

    fun activeCount(): Int = active.size

    fun clear() {
        active.clear()
    }
}
