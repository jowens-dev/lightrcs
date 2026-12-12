package io.lightrcs.provisioning

import androidx.annotation.Keep
import kotlinx.serialization.Serializable

@Keep
enum class ProvisioningMode {
    DOCKER_LAB,
    LIGHTOS_CARRIER_IMS,
}

/**
 * Non-secret provisioning parameters persisted in Room/DataStore.
 * Sensitive credentials (sipAuthPassword, ftHttpCsPwd, pushTickleSecret) MUST be stripped
 * before persistence and stored strictly wrapped in KeyMaterialStore (never logged).
 */
@Keep
@Serializable
data class RcsProvisioningConfig(
    val version: Int,
    val validitySeconds: Long,
    val msisdnE164: String,
    val impuSipUri: String,
    val impiAuthUser: String,
    val sipAuthRealm: String?,
    val sipAuthPassword: String?,
    val homeDomain: String,
    val sipProxyHost: String,
    val sipProxyPort: Int,
    val msrpRelayHost: String?,
    val msrpRelayPort: Int?,
    val ftHttpCsUri: String,
    val ftHttpCsUser: String?,
    val ftHttpCsPwd: String?,
    val kdsBaseUri: String?,
    val mailboxDrainUrl: String?,
    val pushRegistrationUrl: String?,
    val maxFileSizeBytes: Long = 104_857_600L,
    val mlsEnabled: Boolean = true,
    val expiresAtEpochMs: Long,
) {
    /** Returns a copy safe for plaintext DataStore/JSON persistence or diagnostics. */
    fun sanitizedForStorage(): RcsProvisioningConfig =
        copy(sipAuthPassword = null, ftHttpCsPwd = null)
}

sealed interface ProvisioningResult {
    data class Provisioned(val config: RcsProvisioningConfig) : ProvisioningResult
    data class OtpRequired(val sessionCookie: String, val retryAfterSec: Int) : ProvisioningResult
    data class DisabledByCarrier(val reason: String) : ProvisioningResult
    data class TransientFailure(val httpCode: Int?, val message: String) : ProvisioningResult
}

interface RcsProvisioningProvider {
    val mode: ProvisioningMode
    suspend fun isSupportedOnDevice(): Boolean
    suspend fun fetchConfig(currentVersion: Int, otpCode: String? = null): ProvisioningResult
}
