package io.lightrcs.provisioning

import android.util.Xml
import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.helpers.DefaultHandler
import org.xmlpull.v1.XmlPullParser
import java.io.StringReader
import javax.xml.XMLConstants
import javax.xml.parsers.SAXParserFactory

class WapProvisioningException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * GSMA `RCC.14` `<wap-provisioningdoc>` XML parser.
 *
 * Uses Android's built-in `android.util.Xml.newPullParser()` on Android devices and seamlessly
 * falls back to hardened `SAXParserFactory` on pure JVM unit tests (where Android stubs return null).
 *
 * Security invariants:
 * - Hard size cap (`512 KiB`), nesting depth cap (`32`), and element count cap (`4096`).
 * - Strictly rejects `<!DOCTYPE` and `<!ENTITY` declarations and custom entity references
 *   (defense-in-depth against XXE and billion-laughs XML bombs).
 * - Handles `version <= 0` as [ProvisioningResult.DisabledByCarrier].
 */
class WapProvisioningParser(
    private val pullParserProvider: () -> XmlPullParser? = {
        runCatching { Xml.newPullParser() }.getOrNull()
    },
) {
    companion object {
        const val MAX_XML_BYTES: Int = 512 * 1024
        const val MAX_DEPTH: Int = 32
        const val MAX_ELEMENTS: Int = 4_096
        const val DEFAULT_SIP_TLS_PORT: Int = 5061
        const val DEFAULT_MSRP_TLS_PORT: Int = 2855
        const val DEFAULT_MAX_FILE_SIZE_BYTES: Long = 104_857_600L

        private val DOCTYPE_OR_ENTITY_REGEX = Regex(
            """<!\s*(?:DOCTYPE|ENTITY)\b""",
            RegexOption.IGNORE_CASE,
        )
        private val CUSTOM_ENTITY_REF_REGEX = Regex("""&([A-Za-z_][A-Za-z0-9._-]*);""")
        private val PREDEFINED_XML_ENTITIES = setOf("amp", "lt", "gt", "quot", "apos")
        private val E164_EXTRACT_REGEX = Regex("""(\+[1-9]\d{6,14})""")
    }

    private data class WapCharacteristic(
        val type: String,
        val parms: MutableMap<String, String> = LinkedHashMap(),
        val children: MutableList<WapCharacteristic> = mutableListOf(),
    )

    fun parse(
        xml: String,
        nowEpochMs: Long = System.currentTimeMillis(),
        fallbackMsisdnE164: String? = null,
    ): ProvisioningResult {
        return try {
            val cleanedXml = xml.trimStart('\uFEFF', ' ', '\t', '\r', '\n')
            validatePreParseSecurity(cleanedXml)
            val rootChildren = parseDocumentTree(cleanedXml)
            interpretTree(rootChildren, nowEpochMs, fallbackMsisdnE164)
        } catch (e: WapProvisioningException) {
            ProvisioningResult.TransientFailure(httpCode = null, message = e.message ?: "Invalid provisioning XML")
        } catch (t: Throwable) {
            ProvisioningResult.TransientFailure(httpCode = null, message = "Malformed provisioning XML: ${t.message}")
        }
    }

    private fun validatePreParseSecurity(xml: String) {
        if (xml.isBlank()) {
            throw WapProvisioningException("Empty wap-provisioningdoc XML")
        }
        val bytes = xml.toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_XML_BYTES) {
            throw WapProvisioningException("wap-provisioningdoc exceeds $MAX_XML_BYTES-byte cap")
        }
        if (DOCTYPE_OR_ENTITY_REGEX.containsMatchIn(xml)) {
            throw WapProvisioningException("Security rejection: DOCTYPE and ENTITY declarations are forbidden")
        }
        CUSTOM_ENTITY_REF_REGEX.findAll(xml).forEach { match ->
            val entityName = match.groupValues[1]
            if (entityName !in PREDEFINED_XML_ENTITIES) {
                throw WapProvisioningException("Security rejection: custom XML entity '&$entityName;' is forbidden")
            }
        }
    }

    private fun parseDocumentTree(xml: String): List<WapCharacteristic> {
        val pullParser = pullParserProvider()
        return if (pullParser != null) {
            parseWithPullParser(pullParser, xml)
        } else {
            parseWithHardenedSax(xml)
        }
    }

    private fun parseWithPullParser(parser: XmlPullParser, xml: String): List<WapCharacteristic> {
        runCatching { parser.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false) }
        runCatching { parser.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, false) }
        runCatching { parser.setFeature(XmlPullParser.FEATURE_VALIDATION, false) }
        parser.setInput(StringReader(xml))

        val builder = TreeBuilder()
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            when (event) {
                XmlPullParser.DOCDECL -> {
                    throw WapProvisioningException("Security rejection: DOCDECL event encountered")
                }
                XmlPullParser.ENTITY_REF -> {
                    val entity = parser.name ?: ""
                    if (entity !in PREDEFINED_XML_ENTITIES) {
                        throw WapProvisioningException("Security rejection: external/custom entity '&$entity;'")
                    }
                }
                XmlPullParser.START_TAG -> {
                    val attrs = LinkedHashMap<String, String>()
                    for (i in 0 until parser.attributeCount) {
                        val attrName = parser.getAttributeName(i)?.lowercase().orEmpty()
                        val attrVal = parser.getAttributeValue(i).orEmpty()
                        if (attrName.isNotEmpty()) attrs[attrName] = attrVal
                    }
                    builder.onStartElement(parser.name.orEmpty(), attrs)
                }
                XmlPullParser.END_TAG -> {
                    builder.onEndElement(parser.name.orEmpty())
                }
            }
            event = parser.nextToken()
        }
        return builder.finish()
    }

    private fun parseWithHardenedSax(xml: String): List<WapCharacteristic> {
        val factory = SAXParserFactory.newInstance()
        factory.isNamespaceAware = false
        factory.isValidating = false
        runCatching { factory.isXIncludeAware = false }
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false)
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)

        val builder = TreeBuilder()
        val handler = object : DefaultHandler() {
            override fun resolveEntity(publicId: String?, systemId: String?): InputSource {
                throw SAXException("External XML entities are forbidden")
            }

            override fun startElement(uri: String?, localName: String?, qName: String, attributes: Attributes) {
                val attrMap = LinkedHashMap<String, String>()
                for (i in 0 until attributes.length) {
                    attrMap[attributes.getQName(i).lowercase()] = attributes.getValue(i)
                }
                builder.onStartElement(qName, attrMap)
            }

            override fun endElement(uri: String?, localName: String?, qName: String) {
                builder.onEndElement(qName)
            }
        }
        val saxParser = factory.newSAXParser()
        saxParser.parse(InputSource(StringReader(xml)), handler)
        return builder.finish()
    }

    private class TreeBuilder {
        private var sawRoot = false
        private var depth = 0
        private var elementCount = 0
        private val rootCharacteristics = mutableListOf<WapCharacteristic>()
        private val stack = ArrayDeque<WapCharacteristic>()

        fun onStartElement(rawName: String, attrs: Map<String, String>) {
            elementCount++
            if (elementCount > MAX_ELEMENTS) {
                throw WapProvisioningException("wap-provisioningdoc exceeds max element count ($MAX_ELEMENTS)")
            }
            depth++
            if (depth > MAX_DEPTH) {
                throw WapProvisioningException("wap-provisioningdoc exceeds max nesting depth ($MAX_DEPTH)")
            }
            val name = rawName.lowercase()
            if (depth == 1) {
                if (name != "wap-provisioningdoc") {
                    throw WapProvisioningException("Unexpected root element '<$rawName>'; expected '<wap-provisioningdoc>'")
                }
                sawRoot = true
                return
            }
            when (name) {
                "characteristic" -> {
                    val type = attrs["type"]?.trim().orEmpty()
                    val node = WapCharacteristic(type = type)
                    val parent = stack.lastOrNull()
                    if (parent == null) {
                        rootCharacteristics.add(node)
                    } else {
                        parent.children.add(node)
                    }
                    stack.addLast(node)
                }
                "parm" -> {
                    val parmName = attrs["name"]?.trim().orEmpty()
                    val parmValue = attrs["value"] ?: ""
                    val current = stack.lastOrNull()
                    if (current != null && parmName.isNotEmpty()) {
                        current.parms[parmName.lowercase()] = parmValue
                    }
                }
            }
        }

        fun onEndElement(rawName: String) {
            if (rawName.equals("characteristic", ignoreCase = true) && stack.isNotEmpty()) {
                stack.removeLast()
            }
            if (depth > 0) depth--
        }

        fun finish(): List<WapCharacteristic> {
            if (!sawRoot) {
                throw WapProvisioningException("Missing <wap-provisioningdoc> root element")
            }
            if (stack.isNotEmpty()) {
                throw WapProvisioningException("Unclosed <characteristic> elements in XML")
            }
            return rootCharacteristics
        }
    }

    private fun interpretTree(
        roots: List<WapCharacteristic>,
        nowEpochMs: Long,
        fallbackMsisdnE164: String?,
    ): ProvisioningResult {
        val allNodes = flatten(roots)

        val versNode = allNodes.firstOrNull { it.type.equals("VERS", ignoreCase = true) }
        val versionStr = versNode?.parm("version")
            ?: findParmAnywhere(allNodes, "version")
            ?: throw WapProvisioningException("Missing VERS/version parameter")
        val version = versionStr.trim().toIntOrNull()
            ?: throw WapProvisioningException("Invalid VERS/version value: '$versionStr'")

        if (version <= 0) {
            val reason = when (version) {
                0 -> "RCS temporarily disabled by carrier (version=0)"
                -1 -> "RCS permanently disabled by carrier (version=-1)"
                -2 -> "RCS disabled and client reset required by carrier (version=-2)"
                else -> "RCS disabled by carrier (version=$version)"
            }
            return ProvisioningResult.DisabledByCarrier(reason)
        }

        val validitySeconds = versNode?.parm("validity")?.trim()?.toLongOrNull()
            ?.coerceAtLeast(0L)
            ?: 86_400L

        val homeDomain = findParmAnywhere(allNodes, "home_network_domain_name", "homedomain")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: throw WapProvisioningException("Missing Home_network_domain_name")

        val rawImpu = findParmInTyped(allNodes, "Public_user_identity_List", "public_user_identity")
            ?: findParmAnywhere(allNodes, "public_user_identity", "impusipuri")
            ?: fallbackMsisdnE164?.let { "sip:$it@$homeDomain" }
            ?: throw WapProvisioningException("Missing Public_user_identity")

        val impuSipUri = normalizeSipUri(rawImpu.trim(), homeDomain)

        val msisdnE164 = findParmAnywhere(allNodes, "msisdn", "msisdne164")?.trim()?.takeIf { it.isNotEmpty() }
            ?: extractE164(impuSipUri)
            ?: fallbackMsisdnE164?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw WapProvisioningException("Unable to determine E.164 MSISDN from provisioning XML")

        val appAuthNode = allNodes.firstOrNull { it.type.equals("APP_AUTH", ignoreCase = true) }
        val impiAuthUser = findParmAnywhere(allNodes, "private_user_identity", "impiauthuser")
            ?.trim()?.takeIf { it.isNotEmpty() }
            ?: appAuthNode?.parm("username")?.trim()?.takeIf { it.isNotEmpty() }
            ?: "${msisdnE164.removePrefix("+")}@$homeDomain"

        val sipAuthRealm = appAuthNode?.parm("realm")?.trim()?.takeIf { it.isNotEmpty() }
            ?: findParmAnywhere(allNodes, "sipauthrealm")?.trim()?.takeIf { it.isNotEmpty() }
            ?: homeDomain

        val sipAuthPassword = appAuthNode?.parm("userpwd")?.takeIf { it.isNotEmpty() }
            ?: findParmAnywhere(allNodes, "sipauthpassword", "userpwd")?.takeIf { it.isNotEmpty() }

        val pcscfNode = allNodes.firstOrNull {
            it.type.equals("LBO_P-CSCF_Address", ignoreCase = true) ||
                it.type.equals("P-CSCF", ignoreCase = true)
        }
        val (sipProxyHost, sipProxyPort) = resolveSipProxy(pcscfNode, allNodes)

        val (msrpRelayHost, msrpRelayPort) = resolveMsrpRelay(allNodes)

        val ftHttpCsUri = findParmAnywhere(allNodes, "fthttpcsuri", "fthttpcs_uri")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: throw WapProvisioningException("Missing ftHttpCSURI")
        requireHttpsUrl("ftHttpCSURI", ftHttpCsUri)

        val ftHttpCsUser = findParmAnywhere(allNodes, "fthttpcsuser")?.trim()?.takeIf { it.isNotEmpty() }
        val ftHttpCsPwd = findParmAnywhere(allNodes, "fthttpcspwd")?.takeIf { it.isNotEmpty() }

        val kdsBaseUri = findParmAnywhere(allNodes, "kdsbaseuri", "kds_uri", "mlskdsuri")
            ?.trim()?.takeIf { it.isNotEmpty() }
            ?.also { requireHttpsUrl("kdsBaseUri", it) }

        val mailboxDrainUrl = findParmAnywhere(allNodes, "mailboxdrainurl", "mailboxdrainuri")
            ?.trim()?.takeIf { it.isNotEmpty() }
            ?.also { requireHttpsUrl("mailboxDrainUrl", it) }

        val pushRegistrationUrl = findParmAnywhere(allNodes, "pushregistrationurl", "pushregistrationuri")
            ?.trim()?.takeIf { it.isNotEmpty() }
            ?.also { requireHttpsUrl("pushRegistrationUrl", it) }

        val maxFileSizeBytes = parseMaxFileSizeBytes(allNodes)
        val mlsEnabled = parseBooleanFlag(
            findParmAnywhere(allNodes, "mlsenabled", "mlsauth"),
            defaultValue = true,
        )

        val config = RcsProvisioningConfig(
            version = version,
            validitySeconds = validitySeconds,
            msisdnE164 = msisdnE164,
            impuSipUri = impuSipUri,
            impiAuthUser = impiAuthUser,
            sipAuthRealm = sipAuthRealm,
            sipAuthPassword = sipAuthPassword,
            homeDomain = homeDomain,
            sipProxyHost = sipProxyHost,
            sipProxyPort = sipProxyPort,
            msrpRelayHost = msrpRelayHost,
            msrpRelayPort = msrpRelayPort,
            ftHttpCsUri = ftHttpCsUri,
            ftHttpCsUser = ftHttpCsUser,
            ftHttpCsPwd = ftHttpCsPwd,
            kdsBaseUri = kdsBaseUri,
            mailboxDrainUrl = mailboxDrainUrl,
            pushRegistrationUrl = pushRegistrationUrl,
            maxFileSizeBytes = maxFileSizeBytes,
            mlsEnabled = mlsEnabled,
            expiresAtEpochMs = nowEpochMs + validitySeconds * 1_000L,
        )
        return ProvisioningResult.Provisioned(config)
    }

    private fun resolveSipProxy(
        pcscfNode: WapCharacteristic?,
        allNodes: List<WapCharacteristic>,
    ): Pair<String, Int> {
        val rawAddress = pcscfNode?.parm("address")?.trim()?.takeIf { it.isNotEmpty() }
            ?: findParmAnywhere(allNodes, "sipproxyhost")?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw WapProvisioningException("Missing LBO_P-CSCF_Address / sipProxyHost")
        val explicitPort = pcscfNode?.parm("port")?.trim()?.toIntOrNull()
            ?: findParmAnywhere(allNodes, "sipproxyport")?.trim()?.toIntOrNull()
        return parseHostAndPort(rawAddress, explicitPort ?: DEFAULT_SIP_TLS_PORT)
    }

    private fun resolveMsrpRelay(allNodes: List<WapCharacteristic>): Pair<String?, Int?> {
        val rawHost = findParmAnywhere(allNodes, "msrprelayhost", "msrp_relay_host")
            ?.trim()?.takeIf { it.isNotEmpty() }
            ?: return null to null
        val explicitPort = findParmAnywhere(allNodes, "msrprelayport", "msrp_relay_port")
            ?.trim()?.toIntOrNull()
        val (host, port) = parseHostAndPort(rawHost, explicitPort ?: DEFAULT_MSRP_TLS_PORT)
        return host to port
    }

    private fun parseHostAndPort(rawAddress: String, defaultPort: Int): Pair<String, Int> {
        val cleaned = rawAddress
            .removePrefix("sips://")
            .removePrefix("sip://")
            .removePrefix("msrps://")
            .removePrefix("msrp://")
            .substringBefore('/')
            .substringBefore(';')
            .trim()
        if (cleaned.startsWith("[")) {
            val closeIdx = cleaned.indexOf(']')
            if (closeIdx <= 1) throw WapProvisioningException("Invalid IPv6 address: '$rawAddress'")
            val host = cleaned.substring(1, closeIdx)
            val portPart = cleaned.substring(closeIdx + 1)
            val port = if (portPart.startsWith(":")) {
                portPart.substring(1).toIntOrNull()
                    ?: throw WapProvisioningException("Invalid port in '$rawAddress'")
            } else {
                defaultPort
            }
            if (port !in 1..65535) throw WapProvisioningException("Port out of range: $port")
            return host to port
        }
        val colonIdx = cleaned.lastIndexOf(':')
        return if (colonIdx > 0 && cleaned.indexOf(':') == colonIdx) {
            val host = cleaned.substring(0, colonIdx).trim()
            val port = cleaned.substring(colonIdx + 1).trim().toIntOrNull()
                ?: throw WapProvisioningException("Invalid port in '$rawAddress'")
            if (host.isEmpty() || port !in 1..65535) {
                throw WapProvisioningException("Invalid host:port '$rawAddress'")
            }
            host to port
        } else {
            if (cleaned.isEmpty()) throw WapProvisioningException("Empty host in '$rawAddress'")
            if (defaultPort !in 1..65535) throw WapProvisioningException("Port out of range: $defaultPort")
            cleaned to defaultPort
        }
    }

    private fun parseMaxFileSizeBytes(allNodes: List<WapCharacteristic>): Long {
        val explicitBytes = findParmAnywhere(allNodes, "maxfilesizebytes")?.trim()?.toLongOrNull()
        if (explicitBytes != null && explicitBytes > 0L) {
            return explicitBytes.coerceIn(1_024L, DEFAULT_MAX_FILE_SIZE_BYTES)
        }
        val maxSizeFileTr = findParmAnywhere(allNodes, "maxsizefiletr")?.trim()?.toLongOrNull()
        if (maxSizeFileTr != null && maxSizeFileTr > 0L) {
            // GSMA RCC.07 encodes MaxSizeFileTr in KiB (e.g., 102400 = 100 MiB); some labs pass bytes.
            val asBytes = if (maxSizeFileTr <= 500_000L) maxSizeFileTr * 1_024L else maxSizeFileTr
            return asBytes.coerceIn(1_024L, DEFAULT_MAX_FILE_SIZE_BYTES)
        }
        return DEFAULT_MAX_FILE_SIZE_BYTES
    }

    private fun parseBooleanFlag(value: String?, defaultValue: Boolean): Boolean {
        val normalized = value?.trim()?.lowercase() ?: return defaultValue
        return when (normalized) {
            "1", "true", "yes" -> true
            "0", "false", "no" -> false
            else -> defaultValue
        }
    }

    private fun normalizeSipUri(raw: String, homeDomain: String): String =
        when {
            raw.startsWith("sip:", ignoreCase = true) || raw.startsWith("sips:", ignoreCase = true) -> raw
            raw.contains("@") -> "sip:$raw"
            else -> "sip:$raw@$homeDomain"
        }

    private fun extractE164(uri: String): String? = E164_EXTRACT_REGEX.find(uri)?.groupValues?.get(1)

    private fun requireHttpsUrl(field: String, url: String) {
        if (!url.startsWith("https://", ignoreCase = true)) {
            throw WapProvisioningException("$field must use HTTPS: '$url'")
        }
    }

    private fun flatten(nodes: List<WapCharacteristic>): List<WapCharacteristic> {
        val out = mutableListOf<WapCharacteristic>()
        fun visit(node: WapCharacteristic) {
            out.add(node)
            node.children.forEach(::visit)
        }
        nodes.forEach(::visit)
        return out
    }

    private fun WapCharacteristic.parm(vararg names: String): String? {
        for (name in names) {
            val found = parms[name.lowercase()]
            if (found != null) return found
        }
        return null
    }

    private fun findParmInTyped(
        nodes: List<WapCharacteristic>,
        characteristicType: String,
        vararg names: String,
    ): String? {
        for (node in nodes) {
            if (node.type.equals(characteristicType, ignoreCase = true)) {
                val found = node.parm(*names)
                if (found != null) return found
            }
        }
        return null
    }

    private fun findParmAnywhere(nodes: List<WapCharacteristic>, vararg names: String): String? {
        for (name in names) {
            val key = name.lowercase()
            for (node in nodes) {
                val value = node.parms[key]
                if (value != null) return value
            }
        }
        return null
    }
}
