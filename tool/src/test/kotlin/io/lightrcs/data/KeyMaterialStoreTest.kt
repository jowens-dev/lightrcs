package io.lightrcs.data

import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.provisioning.RcsProvisioningConfig
import kotlinx.serialization.json.Json
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class KeyMaterialStoreTest {
    private val json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
    }

    private fun newStore(): Pair<InMemoryAesGcmCipher, KeyMaterialStore> {
        val key = ByteArray(32) { i -> (0xA5 xor (i * 7)).toByte() }
        val cipher = InMemoryAesGcmCipher(keyBytes = key, secureRandom = SecureRandom())
        return cipher to KeyMaterialStore(cipher)
    }

    private fun containsSubarray(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > haystack.size) return false
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }

    @Test
    fun wrappedSecretsContainZeroPlaintextSubstringsAndRoundtripCleanly() {
        val (cipher, store) = newStore()
        try {
            val mlsIdentityPriv = "MLS_ED25519_PRIVATE_KEY_MATERIAL_SECRET_001".toByteArray(Charsets.UTF_8)
            val mlsEpochSecret = "MLS_EPOCH_42_EXPORTER_SECRET_PAYLOAD_999".toByteArray(Charsets.UTF_8)
            val mlsInitPriv = "MLS_KEYPKG_INIT_X25519_PRIV_SECRET_777".toByteArray(Charsets.UTF_8)
            val sipPwd = "SuperSecretSipPassword!2026"
            val ftPwd = "UltraSecretFtHttpPassword#88"
            val pushSecret = "PUSH_HMAC_256_SECRET_TOKEN_XYZ_12345".toByteArray(Charsets.UTF_8)
            val groupId = byteArrayOf(0x01, 0x02, 0x03, 0x04, 0x05, 0x06)

            val wrappedId = store.wrapMlsIdentityKey("sip:+15550100100@ims.lab.local", mlsIdentityPriv)
            val wrappedEpoch = store.wrapMlsEpochSecrets(groupId, 42L, mlsEpochSecret)
            val wrappedInit = store.wrapMlsInitPrivateKey("refhash-deadbeef", mlsInitPriv)
            val wrappedSip = store.wrapSipPassword("15550100100@ims.lab.local", sipPwd)
            val wrappedFt = store.wrapFtPassword("+15550100100", ftPwd)
            val wrappedPush = store.wrapPushTickleSecret("sip:+15550100100@ims.lab.local", pushSecret)

            assertFalse(containsSubarray(wrappedId, mlsIdentityPriv))
            assertFalse(containsSubarray(wrappedEpoch, mlsEpochSecret))
            assertFalse(containsSubarray(wrappedInit, mlsInitPriv))
            assertFalse(containsSubarray(wrappedSip, sipPwd.toByteArray(Charsets.UTF_8)))
            assertFalse(containsSubarray(wrappedFt, ftPwd.toByteArray(Charsets.UTF_8)))
            assertFalse(containsSubarray(wrappedPush, pushSecret))

            assertContentEquals(mlsIdentityPriv, store.unwrapMlsIdentityKey("sip:+15550100100@ims.lab.local", wrappedId))
            assertContentEquals(mlsEpochSecret, store.unwrapMlsEpochSecrets(groupId, 42L, wrappedEpoch))
            assertContentEquals(mlsInitPriv, store.unwrapMlsInitPrivateKey("refhash-deadbeef", wrappedInit))
            assertEquals(sipPwd, store.unwrapSipPassword("15550100100@ims.lab.local", wrappedSip))
            assertEquals(ftPwd, store.unwrapFtPassword("+15550100100", wrappedFt))
            assertContentEquals(pushSecret, store.unwrapPushTickleSecret("sip:+15550100100@ims.lab.local", wrappedPush))

            // Randomized IVs: wrapping the same secret twice produces distinct ciphertexts.
            val wrappedSip2 = store.wrapSipPassword("15550100100@ims.lab.local", sipPwd)
            assertFalse(wrappedSip.contentEquals(wrappedSip2))
        } finally {
            cipher.zeroize()
        }
    }

    @Test
    fun sanitizedProvisioningBundleContainsZeroPlaintextPasswords() {
        val (cipher, store) = newStore()
        try {
            val rawConfig = RcsProvisioningConfig(
                version = 3,
                validitySeconds = 86_400L,
                msisdnE164 = "+15550100100",
                impuSipUri = "sip:+15550100100@ims.lab.local",
                impiAuthUser = "15550100100@ims.lab.local",
                sipAuthRealm = "ims.lab.local",
                sipAuthPassword = "PlaintextSipSecret_ShouldNeverLeak",
                homeDomain = "ims.lab.local",
                sipProxyHost = "kamailio.ims.lab.local",
                sipProxyPort = 5061,
                msrpRelayHost = "acs.ims.lab.local",
                msrpRelayPort = 2855,
                ftHttpCsUri = "https://acs.ims.lab.local:8443/ft/v1/upload",
                ftHttpCsUser = "+15550100100",
                ftHttpCsPwd = "PlaintextFtSecret_ShouldNeverLeak",
                kdsBaseUri = "https://acs.ims.lab.local:8443/kds/v1",
                mailboxDrainUrl = "https://acs.ims.lab.local:8443/mailbox/drain",
                pushRegistrationUrl = "https://acs.ims.lab.local:8443/push/register",
                expiresAtEpochMs = 1_800_000_000_000L,
            )

            val sanitized = rawConfig.sanitizedForStorage()
            assertNull(sanitized.sipAuthPassword)
            assertNull(sanitized.ftHttpCsPwd)

            val bundle = store.wrapProvisioningCredentials(rawConfig)
            assertNull(bundle.sanitizedConfig.sipAuthPassword)
            assertNull(bundle.sanitizedConfig.ftHttpCsPwd)

            val serialized = json.encodeToString(WrappedProvisioningBundle.serializer(), bundle)
            val serializedBytes = serialized.toByteArray(Charsets.UTF_8)
            assertFalse(containsSubarray(serializedBytes, "PlaintextSipSecret_ShouldNeverLeak".toByteArray()))
            assertFalse(containsSubarray(serializedBytes, "PlaintextFtSecret_ShouldNeverLeak".toByteArray()))

            val decodedBundle = json.decodeFromString(WrappedProvisioningBundle.serializer(), serialized)
            val restored = store.unwrapProvisioningCredentials(decodedBundle)
            assertEquals(rawConfig, restored)
        } finally {
            cipher.zeroize()
        }
    }

    @Test
    fun rejectsTamperedBlobsAndCrossDomainAadSubstitution() {
        val (cipher, store) = newStore()
        try {
            val groupId = byteArrayOf(0x10, 0x20, 0x30)
            val secret = "EPOCH_SECRET_KEY".toByteArray(Charsets.UTF_8)
            val wrapped = store.wrapMlsEpochSecrets(groupId, 5L, secret)

            // Flip 1 bit in header/IV/ciphertext/tag -> every single position must be rejected
            for (pos in listOf(0, 2, 13, 15, wrapped.lastIndex)) {
                val tampered = wrapped.copyOf()
                tampered[pos] = (tampered[pos].toInt() xor 0x01).toByte()
                assertFailsWith<KeyMaterialException>("Expected tamper rejection at byte $pos") {
                    store.unwrapMlsEpochSecrets(groupId, 5L, tampered)
                }
            }

            // Wrong epoch AAD must fail
            assertFailsWith<KeyMaterialException> {
                store.unwrapMlsEpochSecrets(groupId, 6L, wrapped)
            }
            // Wrong groupId AAD must fail
            assertFailsWith<KeyMaterialException> {
                store.unwrapMlsEpochSecrets(byteArrayOf(0x10, 0x20, 0x31), 5L, wrapped)
            }

            // Cross-domain substitution (SIP password blob unwrapped as FT password) must fail
            val sipWrapped = store.wrapSipPassword("user@ims.lab.local", "pw-123")
            assertFailsWith<KeyMaterialException> {
                store.unwrapFtPassword("user@ims.lab.local", sipWrapped)
            }

            // Truncated blob rejected
            assertFailsWith<KeyMaterialException> {
                store.unwrapSipPassword("user@ims.lab.local", ByteArray(10))
            }
        } finally {
            cipher.zeroize()
        }
    }

    @Test
    fun configImporterValidatesStrictJsonAndWrapsTokens() {
        val (cipher, store) = newStore()
        try {
            val validJson = """
                {
                    "acsUrl": "https://acs.ims.lab.local:8443/acs/config",
                    "msisdnE164": "+15550100100",
                    "sipProxyHostOverride": "10.0.2.2",
                    "sipProxyPortOverride": 5061,
                    "acsAuthToken": "SecretLabToken_NeverPlaintext",
                    "provisioningMode": "DOCKER_LAB"
                }
            """.trimIndent()

            val parsed = ConfigImporter.parseJson(validJson).getOrThrow()
            assertEquals(ProvisioningMode.DOCKER_LAB, parsed.provisioningMode)
            assertEquals("+15550100100", parsed.msisdnE164)

            val storedBundle = ConfigImporter.wrapForStorage(parsed, store)
            assertNull(storedBundle.sanitizedConfig.acsAuthToken)
            val storedJson = json.encodeToString(StoredLabToolConfigBundle.serializer(), storedBundle)
            assertFalse(storedJson.contains("SecretLabToken_NeverPlaintext"))

            val restored = ConfigImporter.unwrapFromStorage(storedBundle, store)
            assertEquals("SecretLabToken_NeverPlaintext", restored.acsAuthToken)

            // Cleartext HTTP acsUrl rejected
            assertTrue(ConfigImporter.parseJson(validJson.replace("https://", "http://")).isFailure)
            // Invalid E.164 rejected
            assertTrue(ConfigImporter.parseJson(validJson.replace("+15550100100", "5550100")).isFailure)
            // Malformed PEM rejected
            assertFailsWith<ConfigImportException> {
                ConfigImporter.validatePemCertificates("not-a-valid-pem-cert")
            }
        } finally {
            cipher.zeroize()
        }
    }
}
