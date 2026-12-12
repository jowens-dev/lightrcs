package io.lightrcs.transport

import android.util.Xml
import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.helpers.DefaultHandler
import org.xmlpull.v1.XmlPullParser
import java.io.ByteArrayOutputStream
import java.io.StringReader
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import javax.xml.XMLConstants
import javax.xml.parsers.SAXParserFactory

data class CpimMessage(
    val from: String,
    val to: List<String>,
    val dateTimeIso: String,
    val messageId: String,
    val requestedImdn: Set<ImdnType>,
    val innerContentType: String,
    val body: ByteArray,
    val extraHeaders: Map<String, String> = emptyMap(),
) {
    override fun equals(other: Any?): Boolean =
        other is CpimMessage &&
            from == other.from &&
            to == other.to &&
            dateTimeIso == other.dateTimeIso &&
            messageId == other.messageId &&
            requestedImdn == other.requestedImdn &&
            innerContentType == other.innerContentType &&
            body.contentEquals(other.body) &&
            extraHeaders == other.extraHeaders

    override fun hashCode(): Int {
        var result = from.hashCode()
        result = 31 * result + to.hashCode()
        result = 31 * result + dateTimeIso.hashCode()
        result = 31 * result + messageId.hashCode()
        result = 31 * result + requestedImdn.hashCode()
        result = 31 * result + innerContentType.hashCode()
        result = 31 * result + body.contentHashCode()
        result = 31 * result + extraHeaders.hashCode()
        return result
    }
}

data class ImdnNotification(
    val messageId: String,
    val dateTimeIso: String,
    val type: ImdnType,
)

data class IsComposingEvent(
    val isComposing: Boolean,
    val refreshSeconds: Int = 60,
    val contentType: String? = null,
)

/**
 * Pure-Kotlin RFC 3862 CPIM envelope, RFC 5438 IMDN XML, and RFC 3994 `isComposing` XML codec.
 *
 * Binary-safe for arbitrary inner payloads (`text/plain`, `message/mls`, `message/mls-rcs-file-info`,
 * `application/vnd.gsma.rcs-ft-http+xml`, `message/imdn+xml`, `application/im-iscomposing+xml`).
 * Rejects XXE/DOCTYPE payloads and never throws uncaught exceptions on malformed wire input.
 */
object CpimImdnCodec {
    const val CONTENT_TYPE_CPIM: String = "message/cpim"
    const val CONTENT_TYPE_TEXT_PLAIN: String = "text/plain"
    const val CONTENT_TYPE_MLS: String = "message/mls"
    const val CONTENT_TYPE_MLS_FILE_INFO: String = "message/mls-rcs-file-info"
    const val CONTENT_TYPE_FT_HTTP_XML: String = "application/vnd.gsma.rcs-ft-http+xml"
    const val CONTENT_TYPE_IMDN_XML: String = "message/imdn+xml"
    const val CONTENT_TYPE_ISCOMPOSING_XML: String = "application/im-iscomposing+xml"

    const val MAX_CPIM_HEADERS_BYTES: Int = 64 * 1024
    const val MAX_CPIM_BODY_BYTES: Int = 2 * 1024 * 1024
    const val MAX_IMDN_XML_BYTES: Int = 64 * 1024
    const val MAX_ISCOMPOSING_XML_BYTES: Int = 16 * 1024

    private val DOUBLE_CRLF = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
    private val DOCTYPE_OR_ENTITY_REGEX = Regex("""<!\s*(?:DOCTYPE|ENTITY)\b""", RegexOption.IGNORE_CASE)
    private val CUSTOM_ENTITY_REF_REGEX = Regex("""&([A-Za-z_][A-Za-z0-9._-]*);""")
    private val PREDEFINED_XML_ENTITIES = setOf("amp", "lt", "gt", "quot", "apos")

    fun formatIsoUtc(epochMs: Long): String =
        DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(epochMs).atOffset(ZoneOffset.UTC).toInstant())

    fun parseIsoUtcToEpochMs(iso: String, fallbackMs: Long = System.currentTimeMillis()): Long =
        runCatching { Instant.parse(iso.trim()).toEpochMilli() }.getOrElse { fallbackMs }

    fun encodeCpim(message: CpimMessage): ByteArray {
        require(message.body.size <= MAX_CPIM_BODY_BYTES) {
            "CPIM body size ${message.body.size} exceeds $MAX_CPIM_BODY_BYTES-byte cap"
        }
        val sb = StringBuilder(384)
        sb.append("From: ").append(formatAddressHeader(message.from)).append("\r\n")
        message.to.forEach { recipient ->
            sb.append("To: ").append(formatAddressHeader(recipient)).append("\r\n")
        }
        sb.append("DateTime: ").append(sanitizeHeaderValue(message.dateTimeIso)).append("\r\n")
        sb.append("NS: imdn <urn:ietf:params:imdn>\r\n")
        sb.append("imdn.Message-ID: ").append(sanitizeHeaderValue(message.messageId)).append("\r\n")
        if (message.requestedImdn.isNotEmpty()) {
            val dispositions = buildList {
                if (ImdnType.DELIVERED in message.requestedImdn) add("positive-delivery")
                if (ImdnType.DISPLAYED in message.requestedImdn) add("display")
                if (ImdnType.FAILED in message.requestedImdn) add("negative-delivery")
            }.joinToString(", ")
            sb.append("imdn.Disposition-Notification: ").append(dispositions).append("\r\n")
        }
        for ((k, v) in message.extraHeaders) {
            sb.append(sanitizeHeaderValue(k)).append(": ").append(sanitizeHeaderValue(v)).append("\r\n")
        }
        sb.append("\r\n")
        sb.append("Content-Type: ").append(sanitizeHeaderValue(message.innerContentType)).append("\r\n")
        sb.append("Content-Length: ").append(message.body.size).append("\r\n")
        sb.append("\r\n")

        val headerBytes = sb.toString().toByteArray(Charsets.UTF_8)
        require(headerBytes.size <= MAX_CPIM_HEADERS_BYTES) {
            "CPIM header section exceeds $MAX_CPIM_HEADERS_BYTES bytes"
        }
        val out = ByteArrayOutputStream(headerBytes.size + message.body.size)
        out.write(headerBytes)
        out.write(message.body)
        return out.toByteArray()
    }

    /**
     * Decodes an RFC 3862 CPIM envelope without ever throwing uncaught exceptions.
     * Returns `null` on malformed, truncated, or oversized input.
     */
    fun decodeCpim(bytes: ByteArray): CpimMessage? {
        return try {
            decodeCpimInternal(bytes)
        } catch (_: Throwable) {
            null
        }
    }

    private fun decodeCpimInternal(bytes: ByteArray): CpimMessage? {
        if (bytes.isEmpty()) return null
        val outerScanEnd = minOf(bytes.size, MAX_CPIM_HEADERS_BYTES + DOUBLE_CRLF.size)
        val outerSep = SipCodec.indexOfSequence(bytes, DOUBLE_CRLF, 0, outerScanEnd)
        if (outerSep <= 0 || outerSep > MAX_CPIM_HEADERS_BYTES) return null

        val innerStart = outerSep + DOUBLE_CRLF.size
        val innerScanEnd = minOf(bytes.size, MAX_CPIM_HEADERS_BYTES + DOUBLE_CRLF.size)
        val innerSep = SipCodec.indexOfSequence(bytes, DOUBLE_CRLF, innerStart, innerScanEnd)
        if (innerSep <= innerStart || innerSep > MAX_CPIM_HEADERS_BYTES) return null

        val outerHeaderStr = String(bytes, 0, outerSep, Charsets.UTF_8)
        val innerHeaderStr = String(bytes, innerStart, innerSep - innerStart, Charsets.UTF_8)

        var from: String? = null
        val toList = mutableListOf<String>()
        var dateTimeIso = ""
        var messageId = ""
        val requestedImdn = linkedSetOf<ImdnType>()
        val extraHeaders = LinkedHashMap<String, String>()

        val outerLines = outerHeaderStr.split("\r\n")
        if (outerLines.size > 128) return null
        for (line in outerLines) {
            if (line.isEmpty()) continue
            val colon = line.indexOf(':')
            if (colon <= 0) return null
            val key = line.substring(0, colon).trim()
            val value = line.substring(colon + 1).trim()
            when (key.lowercase()) {
                "from" -> from = extractAddressUri(value)
                "to" -> toList.add(extractAddressUri(value))
                "datetime" -> dateTimeIso = value
                "imdn.message-id" -> messageId = value
                "imdn.disposition-notification" -> {
                    value.split(',').map { it.trim().lowercase() }.forEach { token ->
                        when (token) {
                            "positive-delivery" -> requestedImdn.add(ImdnType.DELIVERED)
                            "display" -> requestedImdn.add(ImdnType.DISPLAYED)
                            "negative-delivery" -> requestedImdn.add(ImdnType.FAILED)
                        }
                    }
                }
                "ns" -> Unit
                else -> extraHeaders[key] = value
            }
        }

        var innerContentType: String? = null
        var declaredLength: Int? = null
        val innerLines = innerHeaderStr.split("\r\n")
        if (innerLines.size > 64) return null
        for (line in innerLines) {
            if (line.isEmpty()) continue
            val colon = line.indexOf(':')
            if (colon <= 0) return null
            val key = line.substring(0, colon).trim()
            val value = line.substring(colon + 1).trim()
            when (key.lowercase()) {
                "content-type" -> innerContentType = value
                "content-length" -> {
                    val parsedLen = value.toIntOrNull() ?: return null
                    if (parsedLen < 0 || parsedLen > MAX_CPIM_BODY_BYTES) return null
                    declaredLength = parsedLen
                }
            }
        }

        val resolvedFrom = from?.takeIf { it.isNotEmpty() } ?: return null
        val resolvedContentType = innerContentType?.takeIf { it.isNotEmpty() } ?: return null

        val bodyStart = innerSep + DOUBLE_CRLF.size
        val remaining = bytes.size - bodyStart
        if (remaining < 0 || remaining > MAX_CPIM_BODY_BYTES) return null

        val bodyEnd = if (declaredLength != null) {
            if (declaredLength > remaining) return null
            bodyStart + declaredLength
        } else {
            bytes.size
        }

        val body = if (bodyEnd == bodyStart) ByteArray(0) else bytes.copyOfRange(bodyStart, bodyEnd)
        return CpimMessage(
            from = resolvedFrom,
            to = toList,
            dateTimeIso = dateTimeIso,
            messageId = messageId,
            requestedImdn = requestedImdn,
            innerContentType = resolvedContentType,
            body = body,
            extraHeaders = extraHeaders,
        )
    }

    fun encodeImdnXml(notification: ImdnNotification): String {
        val msgId = escapeXml(notification.messageId)
        val dt = escapeXml(notification.dateTimeIso)
        val bodyBlock = when (notification.type) {
            ImdnType.DELIVERED ->
                "<delivery-notification><status><delivered/></status></delivery-notification>"
            ImdnType.FAILED ->
                "<delivery-notification><status><failed/></status></delivery-notification>"
            ImdnType.DISPLAYED ->
                "<display-notification><status><displayed/></status></display-notification>"
        }
        return buildString(256) {
            append("""<?xml version="1.0" encoding="UTF-8"?>""")
            append("""<imdn xmlns="urn:ietf:params:xml:ns:imdn">""")
            append("<message-id>").append(msgId).append("</message-id>")
            append("<datetime>").append(dt).append("</datetime>")
            append(bodyBlock)
            append("</imdn>")
        }
    }

    fun decodeImdnXml(
        xmlBytes: ByteArray,
        pullParserProvider: () -> XmlPullParser? = { runCatching { Xml.newPullParser() }.getOrNull() },
    ): ImdnNotification? {
        if (xmlBytes.isEmpty() || xmlBytes.size > MAX_IMDN_XML_BYTES) return null
        val xml = String(xmlBytes, Charsets.UTF_8).trimStart('\uFEFF', ' ', '\t', '\r', '\n')
        if (!passesXmlSecurityChecks(xml)) return null

        var messageId: String? = null
        var dateTimeIso: String? = null
        var imdnType: ImdnType? = null
        var sawImdnRoot = false

        val ok = parseSimpleXml(xml, pullParserProvider) { tag, text, isRoot ->
            val local = tag.substringAfterLast(':').lowercase()
            if (isRoot && local == "imdn") sawImdnRoot = true
            when (local) {
                "message-id" -> if (text.isNotBlank()) messageId = text.trim()
                "datetime" -> if (text.isNotBlank()) dateTimeIso = text.trim()
                "delivered" -> imdnType = ImdnType.DELIVERED
                "displayed" -> imdnType = ImdnType.DISPLAYED
                "failed", "error", "forbidden" -> if (imdnType == null) imdnType = ImdnType.FAILED
            }
        }
        if (!ok || !sawImdnRoot) return null
        val id = messageId ?: return null
        val type = imdnType ?: return null
        return ImdnNotification(
            messageId = id,
            dateTimeIso = dateTimeIso ?: "",
            type = type,
        )
    }

    fun encodeIsComposingXml(isComposing: Boolean, refreshSeconds: Int = 60): String {
        val state = if (isComposing) "active" else "idle"
        val boundedRefresh = refreshSeconds.coerceIn(1, 600)
        return buildString(200) {
            append("""<?xml version="1.0" encoding="UTF-8"?>""")
            append("""<isComposing xmlns="urn:ietf:params:xml:ns:im-iscomposing">""")
            append("<state>").append(state).append("</state>")
            append("<contenttype>text/plain</contenttype>")
            if (isComposing) {
                append("<refresh>").append(boundedRefresh).append("</refresh>")
            }
            append("</isComposing>")
        }
    }

    fun decodeIsComposingXml(
        xmlBytes: ByteArray,
        pullParserProvider: () -> XmlPullParser? = { runCatching { Xml.newPullParser() }.getOrNull() },
    ): IsComposingEvent? {
        if (xmlBytes.isEmpty() || xmlBytes.size > MAX_ISCOMPOSING_XML_BYTES) return null
        val xml = String(xmlBytes, Charsets.UTF_8).trimStart('\uFEFF', ' ', '\t', '\r', '\n')
        if (!passesXmlSecurityChecks(xml)) return null

        var sawRoot = false
        var state: String? = null
        var refresh = 60
        var contentType: String? = null

        val ok = parseSimpleXml(xml, pullParserProvider) { tag, text, isRoot ->
            val local = tag.substringAfterLast(':').lowercase()
            if (isRoot && local == "iscomposing") sawRoot = true
            when (local) {
                "state" -> state = text.trim().lowercase()
                "refresh" -> text.trim().toIntOrNull()?.let { refresh = it.coerceIn(1, 600) }
                "contenttype" -> if (text.isNotBlank()) contentType = text.trim()
            }
        }
        if (!ok || !sawRoot) return null
        val composing = when (state) {
            "active" -> true
            "idle" -> false
            else -> return null
        }
        return IsComposingEvent(
            isComposing = composing,
            refreshSeconds = refresh,
            contentType = contentType,
        )
    }

    private fun passesXmlSecurityChecks(xml: String): Boolean {
        if (xml.isBlank()) return false
        if (DOCTYPE_OR_ENTITY_REGEX.containsMatchIn(xml)) return false
        for (match in CUSTOM_ENTITY_REF_REGEX.findAll(xml)) {
            if (match.groupValues[1] !in PREDEFINED_XML_ENTITIES) return false
        }
        return true
    }

    private fun parseSimpleXml(
        xml: String,
        pullParserProvider: () -> XmlPullParser?,
        onElement: (tag: String, text: String, isRoot: Boolean) -> Unit,
    ): Boolean {
        return runCatching {
            val pull = pullParserProvider()
            if (pull != null) {
                runCatching { pull.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false) }
                runCatching { pull.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, false) }
                pull.setInput(StringReader(xml))
                val stack = ArrayDeque<Pair<String, StringBuilder>>()
                var depth = 0
                var elements = 0
                var ev = pull.eventType
                while (ev != XmlPullParser.END_DOCUMENT) {
                    when (ev) {
                        XmlPullParser.DOCDECL -> error("DOCTYPE rejected")
                        XmlPullParser.START_TAG -> {
                            elements++
                            depth++
                            if (elements > 256 || depth > 16) error("XML bounds exceeded")
                            stack.addLast(pull.name to StringBuilder())
                        }
                        XmlPullParser.TEXT -> {
                            stack.lastOrNull()?.second?.append(pull.text)
                        }
                        XmlPullParser.END_TAG -> {
                            val top = stack.removeLastOrNull() ?: error("Mismatched end tag")
                            val wasRoot = depth == 1
                            onElement(top.first, top.second.toString(), wasRoot)
                            depth--
                        }
                    }
                    ev = pull.nextToken()
                }
            } else {
                val factory = SAXParserFactory.newInstance()
                factory.isNamespaceAware = false
                factory.isValidating = false
                runCatching { factory.isXIncludeAware = false }
                factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                factory.setFeature("http://xml.org/sax/features/external-general-entities", false)
                factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
                factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)

                val stack = ArrayDeque<Pair<String, StringBuilder>>()
                var depth = 0
                var elements = 0
                val handler = object : DefaultHandler() {
                    override fun resolveEntity(publicId: String?, systemId: String?): InputSource {
                        throw SAXException("External entities forbidden")
                    }

                    override fun startElement(uri: String?, localName: String?, qName: String, attributes: Attributes) {
                        elements++
                        depth++
                        if (elements > 256 || depth > 16) throw SAXException("XML bounds exceeded")
                        stack.addLast(qName to StringBuilder())
                    }

                    override fun characters(ch: CharArray, start: Int, length: Int) {
                        stack.lastOrNull()?.second?.append(ch, start, length)
                    }

                    override fun endElement(uri: String?, localName: String?, qName: String) {
                        val top = stack.removeLastOrNull() ?: throw SAXException("Mismatched end tag")
                        val wasRoot = depth == 1
                        onElement(top.first, top.second.toString(), wasRoot)
                        depth--
                    }
                }
                factory.newSAXParser().parse(InputSource(StringReader(xml)), handler)
            }
            true
        }.getOrDefault(false)
    }

    private fun formatAddressHeader(uri: String): String {
        val clean = sanitizeHeaderValue(uri).trim()
        return if (clean.startsWith("<") && clean.endsWith(">")) clean else "<$clean>"
    }

    private fun extractAddressUri(headerValue: String): String {
        val lt = headerValue.indexOf('<')
        val gt = headerValue.indexOf('>')
        return if (lt >= 0 && gt > lt) {
            headerValue.substring(lt + 1, gt).trim()
        } else {
            headerValue.trim()
        }
    }

    private fun sanitizeHeaderValue(value: String): String {
        require(!value.contains('\r') && !value.contains('\n')) {
            "CR/LF injection forbidden in CPIM header"
        }
        return value
    }

    private fun escapeXml(value: String): String =
        buildString(value.length) {
            for (c in value) {
                when (c) {
                    '&' -> append("&amp;")
                    '<' -> append("&lt;")
                    '>' -> append("&gt;")
                    '"' -> append("&quot;")
                    '\'' -> append("&apos;")
                    else -> append(c)
                }
            }
        }
}
