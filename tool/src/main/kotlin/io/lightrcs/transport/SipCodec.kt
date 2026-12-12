package io.lightrcs.transport

import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.MD5Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import java.io.ByteArrayOutputStream
import java.util.UUID

data class SipHeader(
    val name: String,
    val value: String,
)

sealed interface SipMessage {
    val sipVersion: String
    val headers: List<SipHeader>
    val body: ByteArray

    fun header(name: String): String? =
        headers.firstOrNull { SipCodec.canonicalHeaderName(it.name).equals(SipCodec.canonicalHeaderName(name), ignoreCase = true) }?.value

    fun headers(name: String): List<String> {
        val target = SipCodec.canonicalHeaderName(name)
        return headers.filter { SipCodec.canonicalHeaderName(it.name).equals(target, ignoreCase = true) }.map { it.value }
    }

    val callId: String? get() = header("Call-ID")
    val cseq: String? get() = header("CSeq")
    val contentType: String? get() = header("Content-Type")
    val contentLength: Int? get() = header("Content-Length")?.trim()?.toIntOrNull()
}

data class SipRequest(
    val method: String,
    val requestUri: String,
    override val sipVersion: String = "SIP/2.0",
    override val headers: List<SipHeader>,
    override val body: ByteArray = ByteArray(0),
) : SipMessage {
    override fun equals(other: Any?): Boolean =
        other is SipRequest &&
            method == other.method &&
            requestUri == other.requestUri &&
            sipVersion == other.sipVersion &&
            headers == other.headers &&
            body.contentEquals(other.body)

    override fun hashCode(): Int {
        var result = method.hashCode()
        result = 31 * result + requestUri.hashCode()
        result = 31 * result + sipVersion.hashCode()
        result = 31 * result + headers.hashCode()
        result = 31 * result + body.contentHashCode()
        return result
    }
}

data class SipResponse(
    val statusCode: Int,
    val reasonPhrase: String,
    override val sipVersion: String = "SIP/2.0",
    override val headers: List<SipHeader>,
    override val body: ByteArray = ByteArray(0),
) : SipMessage {
    override fun equals(other: Any?): Boolean =
        other is SipResponse &&
            statusCode == other.statusCode &&
            reasonPhrase == other.reasonPhrase &&
            sipVersion == other.sipVersion &&
            headers == other.headers &&
            body.contentEquals(other.body)

    override fun hashCode(): Int {
        var result = statusCode
        result = 31 * result + reasonPhrase.hashCode()
        result = 31 * result + sipVersion.hashCode()
        result = 31 * result + headers.hashCode()
        result = 31 * result + body.contentHashCode()
        return result
    }
}

sealed interface SipParseResult {
    data class Ok(val message: SipMessage, val bytesConsumed: Int) : SipParseResult
    data class Incomplete(val neededBytesHint: Int? = null) : SipParseResult
    data class Malformed(val reason: String) : SipParseResult
}

data class DigestChallenge(
    val scheme: String,
    val realm: String,
    val nonce: String,
    val algorithm: String = "MD5",
    val qop: String? = null,
    val opaque: String? = null,
    val stale: Boolean = false,
)

/**
 * Pure-Kotlin RFC 3261 SIP message parser, serializer, and RFC 2617/7616 Digest auth solver.
 *
 * Security & robustness invariants:
 * - Hard header section cap of [MAX_HEADER_SECTION_BYTES] (`64 KiB`), max header count `128`,
 *   max body size `256 KiB`.
 * - Rejects CRLF injection, duplicate mismatched `Content-Length` headers, and malformed framing.
 * - Never throws uncaught exceptions from [parse] on any byte sequence.
 */
object SipCodec {
    const val MAX_HEADER_SECTION_BYTES: Int = 64 * 1024
    const val MAX_HEADER_COUNT: Int = 128
    const val MAX_BODY_BYTES: Int = 256 * 1024
    const val MAX_START_LINE_LENGTH: Int = 4_096

    private val CRLF = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
    private val HEADER_END = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
    private val TOKEN_REGEX = Regex("""^[A-Za-z0-9.!%*_+`'~-]+$""")

    private val COMPACT_HEADER_MAP = mapOf(
        "v" to "Via",
        "f" to "From",
        "t" to "To",
        "i" to "Call-ID",
        "m" to "Contact",
        "l" to "Content-Length",
        "c" to "Content-Type",
        "e" to "Content-Encoding",
        "s" to "Subject",
        "k" to "Supported",
        "o" to "Event",
        "u" to "Allow-Events",
    )

    fun canonicalHeaderName(name: String): String {
        val trimmed = name.trim()
        return if (trimmed.length == 1) {
            COMPACT_HEADER_MAP[trimmed.lowercase()] ?: trimmed
        } else {
            trimmed
        }
    }

    fun parse(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset): SipParseResult {
        return try {
            parseInternal(bytes, offset, length)
        } catch (t: Throwable) {
            SipParseResult.Malformed("Unexpected SIP parse error: ${t.message}")
        }
    }

    private fun parseInternal(bytes: ByteArray, offset: Int, length: Int): SipParseResult {
        if (offset < 0 || length < 0 || offset + length > bytes.size) {
            return SipParseResult.Malformed("Invalid buffer slice bounds")
        }
        val end = offset + length
        var start = offset

        // Skip RFC 5626 CRLF keepalive pings before the start line.
        while (start + 1 < end && bytes[start] == '\r'.code.toByte() && bytes[start + 1] == '\n'.code.toByte()) {
            start += 2
        }
        if (start >= end) {
            return SipParseResult.Incomplete()
        }

        val scanLimit = minOf(end, start + MAX_HEADER_SECTION_BYTES + HEADER_END.size)
        val headerEndIdx = indexOfSequence(bytes, HEADER_END, start, scanLimit)
        if (headerEndIdx < 0) {
            val available = end - start
            return if (available > MAX_HEADER_SECTION_BYTES) {
                SipParseResult.Malformed("SIP header section exceeds $MAX_HEADER_SECTION_BYTES bytes")
            } else {
                SipParseResult.Incomplete()
            }
        }

        val headerSectionBytes = headerEndIdx - start + HEADER_END.size
        if (headerSectionBytes > MAX_HEADER_SECTION_BYTES) {
            return SipParseResult.Malformed("SIP header section exceeds $MAX_HEADER_SECTION_BYTES bytes")
        }

        // Verify no NUL bytes inside the header section.
        for (i in start until headerEndIdx) {
            if (bytes[i] == 0.toByte()) {
                return SipParseResult.Malformed("NUL byte forbidden in SIP headers")
            }
        }

        val headerBlock = String(bytes, start, headerEndIdx - start, Charsets.ISO_8859_1)
        val rawLines = headerBlock.split("\r\n")
        if (rawLines.isEmpty() || rawLines[0].isEmpty()) {
            return SipParseResult.Malformed("Empty SIP start line")
        }

        val startLine = rawLines[0]
        if (startLine.length > MAX_START_LINE_LENGTH || startLine.contains('\r') || startLine.contains('\n')) {
            return SipParseResult.Malformed("Invalid SIP start line")
        }

        val unfoldedLines = mutableListOf<String>()
        for (i in 1 until rawLines.size) {
            val line = rawLines[i]
            if (line.contains('\r') || line.contains('\n')) {
                return SipParseResult.Malformed("Bare CR/LF forbidden in SIP header line")
            }
            if (line.startsWith(" ") || line.startsWith("\t")) {
                if (unfoldedLines.isEmpty()) {
                    return SipParseResult.Malformed("Folded continuation line without preceding header")
                }
                val prev = unfoldedLines.removeAt(unfoldedLines.lastIndex)
                unfoldedLines.add("$prev ${line.trim()}")
            } else if (line.isNotEmpty()) {
                unfoldedLines.add(line)
            }
        }

        if (unfoldedLines.size > MAX_HEADER_COUNT) {
            return SipParseResult.Malformed("SIP header count exceeds $MAX_HEADER_COUNT")
        }

        val headers = ArrayList<SipHeader>(unfoldedLines.size)
        var parsedContentLength: Int? = null
        for (line in unfoldedLines) {
            val colonIdx = line.indexOf(':')
            if (colonIdx <= 0) {
                return SipParseResult.Malformed("SIP header missing colon delimiter")
            }
            val rawName = line.substring(0, colonIdx).trim()
            val value = line.substring(colonIdx + 1).trim()
            if (rawName.isEmpty() || !TOKEN_REGEX.matches(rawName)) {
                return SipParseResult.Malformed("Invalid SIP header name '$rawName'")
            }
            val canonical = canonicalHeaderName(rawName)
            if (canonical.equals("Content-Length", ignoreCase = true)) {
                val cl = value.toIntOrNull()
                if (cl == null || cl < 0 || cl > MAX_BODY_BYTES) {
                    return SipParseResult.Malformed("Invalid or oversized Content-Length: '$value'")
                }
                if (parsedContentLength != null && parsedContentLength != cl) {
                    return SipParseResult.Malformed("Conflicting duplicate Content-Length headers")
                }
                parsedContentLength = cl
            }
            headers.add(SipHeader(canonical, value))
        }

        val bodyStart = headerEndIdx + HEADER_END.size
        val contentLength = parsedContentLength ?: 0
        val bodyEnd = bodyStart + contentLength
        if (bodyEnd > end) {
            return SipParseResult.Incomplete(neededBytesHint = bodyEnd - end)
        }

        val body = if (contentLength == 0) {
            ByteArray(0)
        } else {
            bytes.copyOfRange(bodyStart, bodyEnd)
        }

        val message = parseStartLine(startLine, headers, body)
            ?: return SipParseResult.Malformed("Unrecognized SIP start line: '$startLine'")

        return SipParseResult.Ok(message = message, bytesConsumed = bodyEnd - offset)
    }

    private fun parseStartLine(
        startLine: String,
        headers: List<SipHeader>,
        body: ByteArray,
    ): SipMessage? {
        if (startLine.startsWith("SIP/")) {
            val firstSpace = startLine.indexOf(' ')
            if (firstSpace <= 4) return null
            val version = startLine.substring(0, firstSpace)
            if (version != "SIP/2.0") return null
            val rest = startLine.substring(firstSpace + 1)
            val secondSpace = rest.indexOf(' ')
            val statusStr = if (secondSpace < 0) rest else rest.substring(0, secondSpace)
            val reason = if (secondSpace < 0) "" else rest.substring(secondSpace + 1)
            if (statusStr.length != 3) return null
            val statusCode = statusStr.toIntOrNull() ?: return null
            if (statusCode !in 100..699) return null
            return SipResponse(
                statusCode = statusCode,
                reasonPhrase = reason,
                sipVersion = version,
                headers = headers,
                body = body,
            )
        } else {
            val parts = startLine.split(' ')
            if (parts.size != 3) return null
            val method = parts[0]
            val requestUri = parts[1]
            val version = parts[2]
            if (version != "SIP/2.0") return null
            if (method.isEmpty() || !TOKEN_REGEX.matches(method)) return null
            if (requestUri.isEmpty()) return null
            return SipRequest(
                method = method,
                requestUri = requestUri,
                sipVersion = version,
                headers = headers,
                body = body,
            )
        }
    }

    fun serialize(message: SipMessage): ByteArray {
        require(message.body.size <= MAX_BODY_BYTES) {
            "SIP body size ${message.body.size} exceeds $MAX_BODY_BYTES-byte cap"
        }
        val sb = StringBuilder(512)
        when (message) {
            is SipRequest -> {
                validateNoCrLf("method", message.method)
                validateNoCrLf("requestUri", message.requestUri)
                sb.append(message.method).append(' ')
                    .append(message.requestUri).append(' ')
                    .append(message.sipVersion).append("\r\n")
            }
            is SipResponse -> {
                validateNoCrLf("reasonPhrase", message.reasonPhrase)
                require(message.statusCode in 100..699) { "Invalid SIP status code ${message.statusCode}" }
                sb.append(message.sipVersion).append(' ')
                    .append(message.statusCode).append(' ')
                    .append(message.reasonPhrase).append("\r\n")
            }
        }

        for (header in message.headers) {
            val canonical = canonicalHeaderName(header.name)
            if (canonical.equals("Content-Length", ignoreCase = true)) continue
            validateNoCrLf("header name", canonical)
            validateNoCrLf("header value", header.value)
            sb.append(canonical).append(": ").append(header.value).append("\r\n")
        }
        sb.append("Content-Length: ").append(message.body.size).append("\r\n\r\n")

        val headerBytes = sb.toString().toByteArray(Charsets.ISO_8859_1)
        require(headerBytes.size <= MAX_HEADER_SECTION_BYTES) {
            "Serialized SIP header section (${headerBytes.size} bytes) exceeds $MAX_HEADER_SECTION_BYTES-byte cap"
        }
        if (message.body.isEmpty()) return headerBytes

        val out = ByteArrayOutputStream(headerBytes.size + message.body.size)
        out.write(headerBytes)
        out.write(message.body)
        return out.toByteArray()
    }

    /**
     * Parses a `WWW-Authenticate` or `Proxy-Authenticate` Digest challenge header (RFC 2617 / RFC 7616).
     */
    fun parseDigestChallenge(headerValue: String): DigestChallenge? {
        val trimmed = headerValue.trim()
        if (!trimmed.startsWith("Digest ", ignoreCase = true)) return null
        val paramsStr = trimmed.substring(7).trim()
        val params = parseAuthParams(paramsStr)
        val realm = params["realm"] ?: return null
        val nonce = params["nonce"] ?: return null
        val algorithm = params["algorithm"]?.uppercase() ?: "MD5"
        val qop = params["qop"]
        val opaque = params["opaque"]
        val stale = params["stale"]?.equals("true", ignoreCase = true) == true
        return DigestChallenge(
            scheme = "Digest",
            realm = realm,
            nonce = nonce,
            algorithm = algorithm,
            qop = qop,
            opaque = opaque,
            stale = stale,
        )
    }

    /**
     * Builds an RFC 2617 / RFC 7616 `Authorization` / `Proxy-Authorization` Digest response header.
     * Supports `MD5`, `MD5-sess`, `SHA-256`, and `SHA-256-sess` via lightweight BouncyCastle digests.
     */
    fun buildDigestAuthorization(
        challenge: DigestChallenge,
        username: String,
        password: String,
        method: String,
        uri: String,
        cnonce: String = randomTokenHex(16),
        nc: String = "00000001",
        entityBody: ByteArray = ByteArray(0),
    ): String {
        val algoUpper = challenge.algorithm.uppercase()
        val isSha256 = algoUpper.startsWith("SHA-256") || algoUpper.startsWith("SHA256")
        val isSess = algoUpper.endsWith("-SESS")

        fun hashHex(data: ByteArray): String {
            val digest: Digest = if (isSha256) SHA256Digest() else MD5Digest()
            digest.update(data, 0, data.size)
            val out = ByteArray(digest.digestSize)
            digest.doFinal(out, 0)
            return out.toHexLower()
        }

        fun hashStr(text: String): String = hashHex(text.toByteArray(Charsets.UTF_8))

        val baseHa1 = hashStr("$username:${challenge.realm}:$password")
        val ha1 = if (isSess) {
            hashStr("$baseHa1:${challenge.nonce}:$cnonce")
        } else {
            baseHa1
        }

        val selectedQop = selectQop(challenge.qop)
        val ha2 = when (selectedQop) {
            "auth-int" -> hashStr("$method:$uri:${hashHex(entityBody)}")
            else -> hashStr("$method:$uri")
        }

        val response = if (selectedQop != null) {
            hashStr("$ha1:${challenge.nonce}:$nc:$cnonce:$selectedQop:$ha2")
        } else {
            hashStr("$ha1:${challenge.nonce}:$ha2")
        }

        val parts = mutableListOf(
            """username="${escapeQuoted(username)}"""",
            """realm="${escapeQuoted(challenge.realm)}"""",
            """nonce="${escapeQuoted(challenge.nonce)}"""",
            """uri="${escapeQuoted(uri)}"""",
            """response="$response"""",
            """algorithm=${challenge.algorithm}""",
        )
        if (selectedQop != null) {
            parts.add("qop=$selectedQop")
            parts.add("nc=$nc")
            parts.add("""cnonce="${escapeQuoted(cnonce)}"""")
        }
        if (!challenge.opaque.isNullOrEmpty()) {
            parts.add("""opaque="${escapeQuoted(challenge.opaque)}"""")
        }
        return "Digest ${parts.joinToString(", ")}"
    }

    fun newBranch(): String = "z9hG4bK-${UUID.randomUUID().toString().replace("-", "").take(16)}"

    fun newCallId(domain: String): String = "${UUID.randomUUID()}@$domain"

    fun newTag(): String = UUID.randomUUID().toString().replace("-", "").take(12)

    fun extractCSeqNumber(cseqHeader: String?): Int? =
        cseqHeader?.trim()?.substringBefore(' ')?.toIntOrNull()

    fun extractCSeqMethod(cseqHeader: String?): String? =
        cseqHeader?.trim()?.substringAfter(' ', missingDelimiterValue = "")?.trim()?.takeIf { it.isNotEmpty() }

    fun buildRegisterRequest(
        homeDomain: String,
        impuSipUri: String,
        localContactHost: String,
        localContactPort: Int,
        callId: String,
        cseq: Int,
        expiresSec: Int = 3600,
        fromTag: String = newTag(),
        authorizationHeader: SipHeader? = null,
    ): SipRequest {
        val headers = mutableListOf(
            SipHeader("Via", "SIP/2.0/TLS $localContactHost:$localContactPort;branch=${newBranch()};rport"),
            SipHeader("Max-Forwards", "70"),
            SipHeader("From", "<$impuSipUri>;tag=$fromTag"),
            SipHeader("To", "<$impuSipUri>"),
            SipHeader("Call-ID", callId),
            SipHeader("CSeq", "$cseq REGISTER"),
            SipHeader(
                "Contact",
                "<sip:${impuSipUri.removePrefix("sip:").substringBefore('@')}@$localContactHost:$localContactPort;transport=tls>;" +
                    """+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.msg,urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session";""" +
                    """+g.gsma.rcs.isbot="false"""",
            ),
            SipHeader("Expires", expiresSec.toString()),
            SipHeader("User-Agent", "LightRCS/0.1.0 UP_3.0"),
        )
        authorizationHeader?.let { headers.add(it) }
        return SipRequest(
            method = "REGISTER",
            requestUri = "sip:$homeDomain",
            headers = headers,
            body = ByteArray(0),
        )
    }

    fun buildMessageRequest(
        destinationUri: String,
        fromSipUri: String,
        localContactHost: String,
        localContactPort: Int,
        callId: String,
        cseq: Int,
        contributionId: String,
        contentType: String,
        body: ByteArray,
        fromTag: String = newTag(),
        authorizationHeader: SipHeader? = null,
    ): SipRequest {
        val headers = mutableListOf(
            SipHeader("Via", "SIP/2.0/TLS $localContactHost:$localContactPort;branch=${newBranch()};rport"),
            SipHeader("Max-Forwards", "70"),
            SipHeader("From", "<$fromSipUri>;tag=$fromTag"),
            SipHeader("To", "<$destinationUri>"),
            SipHeader("Call-ID", callId),
            SipHeader("CSeq", "$cseq MESSAGE"),
            SipHeader("Contribution-ID", contributionId),
            SipHeader("Conversation-ID", contributionId),
            SipHeader("Accept-Contact", """*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.msg""""),
            SipHeader("Content-Type", contentType),
            SipHeader("User-Agent", "LightRCS/0.1.0 UP_3.0"),
        )
        authorizationHeader?.let { headers.add(it) }
        return SipRequest(
            method = "MESSAGE",
            requestUri = destinationUri,
            headers = headers,
            body = body.copyOf(),
        )
    }

    fun buildResponseFor(
        request: SipRequest,
        statusCode: Int,
        reasonPhrase: String,
        extraHeaders: List<SipHeader> = emptyList(),
        body: ByteArray = ByteArray(0),
    ): SipResponse {
        val headers = mutableListOf<SipHeader>()
        request.headers("Via").forEach { headers.add(SipHeader("Via", it)) }
        request.header("From")?.let { headers.add(SipHeader("From", it)) }
        request.header("To")?.let { to ->
            val withTag = if (to.contains(";tag=", ignoreCase = true)) to else "$to;tag=${newTag()}"
            headers.add(SipHeader("To", withTag))
        }
        request.header("Call-ID")?.let { headers.add(SipHeader("Call-ID", it)) }
        request.header("CSeq")?.let { headers.add(SipHeader("CSeq", it)) }
        headers.addAll(extraHeaders)
        return SipResponse(
            statusCode = statusCode,
            reasonPhrase = reasonPhrase,
            headers = headers,
            body = body.copyOf(),
        )
    }

    private fun selectQop(rawQop: String?): String? {
        if (rawQop.isNullOrBlank()) return null
        val options = rawQop.split(',').map { it.trim().lowercase() }.filter { it.isNotEmpty() }
        return when {
            "auth" in options -> "auth"
            "auth-int" in options -> "auth-int"
            else -> null
        }
    }

    private fun parseAuthParams(input: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        var i = 0
        val n = input.length
        while (i < n) {
            while (i < n && (input[i] == ' ' || input[i] == ',' || input[i] == '\t')) i++
            if (i >= n) break
            val keyStart = i
            while (i < n && input[i] != '=' && input[i] != ',') i++
            val key = input.substring(keyStart, i).trim().lowercase()
            if (i >= n || input[i] != '=') {
                i++
                continue
            }
            i++ // skip '='
            while (i < n && (input[i] == ' ' || input[i] == '\t')) i++
            val value = if (i < n && input[i] == '"') {
                i++ // skip opening quote
                val sb = StringBuilder()
                while (i < n && input[i] != '"') {
                    if (input[i] == '\\' && i + 1 < n) {
                        i++
                    }
                    sb.append(input[i])
                    i++
                }
                if (i < n && input[i] == '"') i++
                sb.toString()
            } else {
                val valStart = i
                while (i < n && input[i] != ',') i++
                input.substring(valStart, i).trim()
            }
            if (key.isNotEmpty()) {
                result[key] = value
            }
        }
        return result
    }

    private fun validateNoCrLf(label: String, value: String) {
        require(!value.contains('\r') && !value.contains('\n')) {
            "CR/LF injection forbidden in SIP $label"
        }
    }

    private fun escapeQuoted(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"")

    private fun randomTokenHex(byteLen: Int): String =
        UUID.randomUUID().toString().replace("-", "").take(byteLen * 2)

    private fun ByteArray.toHexLower(): String {
        val chars = CharArray(size * 2)
        val digits = "0123456789abcdef"
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            chars[i * 2] = digits[v ushr 4]
            chars[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(chars)
    }

    internal fun indexOfSequence(haystack: ByteArray, needle: ByteArray, fromIndex: Int, endIndex: Int): Int {
        if (needle.isEmpty()) return fromIndex
        val maxStart = endIndex - needle.size
        if (maxStart < fromIndex) return -1
        outer@ for (i in fromIndex..maxStart) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }
}
