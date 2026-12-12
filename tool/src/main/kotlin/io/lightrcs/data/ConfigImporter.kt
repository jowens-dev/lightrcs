package io.lightrcs.data

import androidx.annotation.Keep
import com.thelightphone.sdk.SealedLightContext
import io.lightrcs.provisioning.ProvisioningMode
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

/**
 * Tool Manager JSON configuration for [ProvisioningMode.DOCKER_LAB] and optional lab overrides.
 * Sensitive fields ([acsAuthToken]) MUST be stripped via [sanitizedForStorage] before persistence
 * and stored exclusively wrapped in [KeyMaterialStore].
 */
@Keep
@Serializable
data class LabToolConfig(
    val acsUrl: String,
    val msisdnE164: String,
    val labCaPem: String? = null,
    val sipProxyHostOverride: String? = null,
    val sipProxyPortOverride: Int? = null,
    val msrpRelayHostOverride: String? = null,
    val msrpRelayPortOverride: Int? = null,
    val kdsBaseUriOverride: String? = null,
    val mailboxDrainUrlOverride: String? = null,
    val pushRegistrationUrlOverride: String? = null,
    val acsAuthToken: String? = null,
    val provisioningMode: ProvisioningMode = ProvisioningMode.DOCKER_LAB,
) {
    /** Returns a copy with transient secrets removed so plaintext tokens are never persisted. */
    fun sanitizedForStorage(): LabToolConfig = copy(acsAuthToken = null)
}

@Keep
@Serializable
data class StoredLabToolConfigBundle(
    val sanitizedConfig: LabToolConfig,
    val acsAuthTokenWrappedB64: String? = null,
)

class ConfigImportException(message: String, cause: Throwable? = null) : IllegalArgumentException(message, cause)

/**
 * Parses and validates Tool Manager JSON configuration delivered through [com.thelightphone.sdk.LightFileShare]
 * with optional fallback to the allowlisted `assets/lab_ca.txt` certificate in `DOCKER_LAB` mode.
 */
object ConfigImporter {
    const val DEFAULT_CONFIG_FILE: String = "lightrcs_config.json"
    const val FALLBACK_LAB_CA_ASSET: String = "lab_ca.txt"
    const val MAX_CONFIG_BYTES: Int = 128 * 1024

    private val E164_REGEX = Regex("""^\+[1-9]\d{6,14}$""")
    private const val PEM_BEGIN_MARKER = "-----BEGIN CERTIFICATE-----"
    private const val PEM_END_MARKER = "-----END CERTIFICATE-----"

    private val json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
    }

    /** Parses and strictly validates [jsonText] on JVM or Android. */
    fun parseJson(jsonText: String): Result<LabToolConfig> = runCatching {
        val byteLen = jsonText.toByteArray(Charsets.UTF_8).size
        if (byteLen == 0) {
            throw ConfigImportException("Configuration JSON is empty")
        }
        if (byteLen > MAX_CONFIG_BYTES) {
            throw ConfigImportException("Configuration JSON exceeds $MAX_CONFIG_BYTES-byte cap")
        }
        val parsed = json.decodeFromString(LabToolConfig.serializer(), jsonText)
        validateConfig(parsed)
        parsed
    }

    fun validateConfig(config: LabToolConfig) {
        if (!config.acsUrl.startsWith("https://", ignoreCase = true)) {
            throw ConfigImportException("acsUrl must use HTTPS (cleartext HTTP is forbidden)")
        }
        if (!E164_REGEX.matches(config.msisdnE164)) {
            throw ConfigImportException("msisdnE164 must be a valid E.164 phone number (e.g. +15550100100)")
        }
        config.sipProxyPortOverride?.let { port ->
            if (port !in 1..65535) throw ConfigImportException("Invalid sipProxyPortOverride: $port")
        }
        config.msrpRelayPortOverride?.let { port ->
            if (port !in 1..65535) throw ConfigImportException("Invalid msrpRelayPortOverride: $port")
        }
        listOf(
            "kdsBaseUriOverride" to config.kdsBaseUriOverride,
            "mailboxDrainUrlOverride" to config.mailboxDrainUrlOverride,
            "pushRegistrationUrlOverride" to config.pushRegistrationUrlOverride,
        ).forEach { (field, url) ->
            if (!url.isNullOrBlank() && !url.startsWith("https://", ignoreCase = true)) {
                throw ConfigImportException("$field must use HTTPS")
            }
        }
        config.labCaPem?.takeIf { it.isNotBlank() }?.let { pem ->
            validatePemCertificates(pem)
        }
    }

    /**
     * Parses and validates one or more PEM-encoded X.509 certificates.
     * Rejects malformed headers, truncated payloads, or non-X.509 content.
     */
    fun validatePemCertificates(pem: String): List<X509Certificate> {
        val trimmed = pem.trim()
        if (!trimmed.contains(PEM_BEGIN_MARKER) || !trimmed.contains(PEM_END_MARKER)) {
            throw ConfigImportException("Invalid PEM format: missing X.509 certificate delimiters")
        }
        val factory = CertificateFactory.getInstance("X.509")
        val certs = try {
            ByteArrayInputStream(trimmed.toByteArray(Charsets.US_ASCII)).use { input ->
                factory.generateCertificates(input)
                    .filterIsInstance<X509Certificate>()
            }
        } catch (t: Throwable) {
            throw ConfigImportException("Failed to parse X.509 PEM certificate", t)
        }
        if (certs.isEmpty()) {
            throw ConfigImportException("PEM block contained zero valid X.509 certificates")
        }
        return certs
    }

    /**
     * Loads and validates [LabToolConfig] from LightOS Tool Manager [com.thelightphone.sdk.LightFileShare].
     * Returns `Result.success(null)` if the config file does not exist yet.
     */
    fun loadFromFileShare(
        lightContext: SealedLightContext,
        relativePath: String = DEFAULT_CONFIG_FILE,
    ): Result<LabToolConfig?> = runCatching {
        if (!lightContext.fileShare.exists(relativePath)) {
            return@runCatching null
        }
        val rawBytes = lightContext.fileShare.readStream(relativePath) { stream ->
            val buf = ByteArray(MAX_CONFIG_BYTES + 1)
            var total = 0
            while (total < buf.size) {
                val read = stream.read(buf, total, buf.size - total)
                if (read <= 0) break
                total += read
            }
            if (total > MAX_CONFIG_BYTES) {
                throw ConfigImportException("Config file exceeds $MAX_CONFIG_BYTES-byte cap")
            }
            buf.copyOf(total)
        } ?: return@runCatching null

        val parsed = parseJson(String(rawBytes, Charsets.UTF_8)).getOrThrow()
        val effectiveCaPem = resolveLabCaPem(parsed, lightContext)
        parsed.copy(labCaPem = effectiveCaPem)
    }

    /**
     * Resolves the lab CA PEM strictly for [ProvisioningMode.DOCKER_LAB].
     * Production [ProvisioningMode.LIGHTOS_CARRIER_IMS] ALWAYS returns `null` so only
     * Android's system CA store is trusted.
     */
    fun resolveLabCaPem(
        config: LabToolConfig,
        lightContext: SealedLightContext? = null,
    ): String? {
        if (config.provisioningMode != ProvisioningMode.DOCKER_LAB) {
            return null
        }
        val inlinePem = config.labCaPem?.takeIf { it.isNotBlank() }
        if (inlinePem != null) {
            validatePemCertificates(inlinePem)
            return inlinePem
        }
        if (lightContext == null) return null
        val fallbackBytes = runCatching { lightContext.readAsset(FALLBACK_LAB_CA_ASSET) }.getOrNull()
            ?: return null
        val fallbackPem = String(fallbackBytes, Charsets.US_ASCII).trim()
        if (fallbackPem.isEmpty()) return null
        validatePemCertificates(fallbackPem)
        return fallbackPem
    }

    /**
     * Strips plaintext [LabToolConfig.acsAuthToken] and wraps it in [KeyMaterialStore]
     * so persisted Tool Manager configuration never exposes secrets at rest.
     */
    fun wrapForStorage(
        config: LabToolConfig,
        keyMaterialStore: KeyMaterialStore,
    ): StoredLabToolConfigBundle {
        val sanitized = config.sanitizedForStorage()
        val wrappedToken = config.acsAuthToken?.takeIf { it.isNotEmpty() }?.let { token ->
            Base64.getEncoder()
                .encodeToString(keyMaterialStore.wrapAcsAuthToken(config.acsUrl, token))
        }
        return StoredLabToolConfigBundle(
            sanitizedConfig = sanitized,
            acsAuthTokenWrappedB64 = wrappedToken,
        )
    }

    fun unwrapFromStorage(
        bundle: StoredLabToolConfigBundle,
        keyMaterialStore: KeyMaterialStore,
    ): LabToolConfig {
        val token = bundle.acsAuthTokenWrappedB64?.let { b64 ->
            val raw = Base64.getDecoder().decode(b64)
            keyMaterialStore.unwrapAcsAuthToken(bundle.sanitizedConfig.acsUrl, raw)
        }
        return bundle.sanitizedConfig.copy(acsAuthToken = token)
    }
}
