package io.lightrcs.provisioning

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class WapProvisioningParserTest {
    private val parser = WapProvisioningParser(pullParserProvider = { null })
    private val fixedNowMs = 1_765_000_000_000L

    private val validRcc14Xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <wap-provisioningdoc version="1.1">
            <characteristic type="VERS">
                <parm name="version" value="7"/>
                <parm name="validity" value="86400"/>
            </characteristic>
            <characteristic type="TOKEN">
                <parm name="token" value="tok-abc-123"/>
                <parm name="validity" value="86400"/>
            </characteristic>
            <characteristic type="APPLICATION">
                <parm name="AppID" value="ap2001"/>
                <parm name="Home_network_domain_name" value="ims.lab.local"/>
                <parm name="Private_user_identity" value="15550100100@ims.lab.local"/>
                <characteristic type="Public_user_identity_List">
                    <parm name="Public_user_identity" value="sip:+15550100100@ims.lab.local"/>
                </characteristic>
                <characteristic type="LBO_P-CSCF_Address">
                    <parm name="Address" value="kamailio.ims.lab.local:5061"/>
                    <parm name="AddressType" value="FQDN"/>
                </characteristic>
                <characteristic type="APP_AUTH">
                    <parm name="AuthType" value="Digest"/>
                    <parm name="Realm" value="ims.lab.local"/>
                    <parm name="UserName" value="15550100100@ims.lab.local"/>
                    <parm name="UserPwd" value="lab-sip-secret-99"/>
                </characteristic>
            </characteristic>
            <characteristic type="APPLICATION">
                <parm name="AppID" value="ap2002"/>
                <characteristic type="SERVICES">
                    <parm name="ChatAuth" value="1"/>
                    <parm name="ftAuth" value="1"/>
                </characteristic>
                <characteristic type="IM">
                    <parm name="ftHttpCSURI" value="https://acs.ims.lab.local:8443/ft/v1/upload"/>
                    <parm name="ftHttpCSUser" value="+15550100100"/>
                    <parm name="ftHttpCSPwd" value="lab-ft-secret-88"/>
                    <parm name="MaxSizeFileTr" value="102400"/>
                    <parm name="msrpRelayHost" value="acs.ims.lab.local"/>
                    <parm name="msrpRelayPort" value="2855"/>
                </characteristic>
                <characteristic type="EXT">
                    <parm name="kdsBaseUri" value="https://acs.ims.lab.local:8443/kds/v1"/>
                    <parm name="mailboxDrainUrl" value="https://acs.ims.lab.local:8443/mailbox/drain"/>
                    <parm name="pushRegistrationUrl" value="https://acs.ims.lab.local:8443/push/register"/>
                    <parm name="mlsEnabled" value="1"/>
                </characteristic>
            </characteristic>
        </wap-provisioningdoc>
    """.trimIndent()

    @Test
    fun parsesValidGsmaRcc14ProvisioningXml() {
        val result = parser.parse(validRcc14Xml, nowEpochMs = fixedNowMs)
        val provisioned = assertIs<ProvisioningResult.Provisioned>(result)
        val cfg = provisioned.config

        assertEquals(7, cfg.version)
        assertEquals(86_400L, cfg.validitySeconds)
        assertEquals("+15550100100", cfg.msisdnE164)
        assertEquals("sip:+15550100100@ims.lab.local", cfg.impuSipUri)
        assertEquals("15550100100@ims.lab.local", cfg.impiAuthUser)
        assertEquals("ims.lab.local", cfg.sipAuthRealm)
        assertEquals("lab-sip-secret-99", cfg.sipAuthPassword)
        assertEquals("ims.lab.local", cfg.homeDomain)
        assertEquals("kamailio.ims.lab.local", cfg.sipProxyHost)
        assertEquals(5061, cfg.sipProxyPort)
        assertEquals("acs.ims.lab.local", cfg.msrpRelayHost)
        assertEquals(2855, cfg.msrpRelayPort)
        assertEquals("https://acs.ims.lab.local:8443/ft/v1/upload", cfg.ftHttpCsUri)
        assertEquals("+15550100100", cfg.ftHttpCsUser)
        assertEquals("lab-ft-secret-88", cfg.ftHttpCsPwd)
        assertEquals("https://acs.ims.lab.local:8443/kds/v1", cfg.kdsBaseUri)
        assertEquals("https://acs.ims.lab.local:8443/mailbox/drain", cfg.mailboxDrainUrl)
        assertEquals("https://acs.ims.lab.local:8443/push/register", cfg.pushRegistrationUrl)
        assertEquals(102_400L * 1_024L, cfg.maxFileSizeBytes)
        assertTrue(cfg.mlsEnabled)
        assertEquals(fixedNowMs + 86_400_000L, cfg.expiresAtEpochMs)
    }

    @Test
    fun parsesIpv6PcscfAddressAndMlsDisabledFlag() {
        val xml = validRcc14Xml
            .replace("kamailio.ims.lab.local:5061", "[2001:db8::10]:5065")
            .replace("""<parm name="mlsEnabled" value="1"/>""", """<parm name="mlsEnabled" value="0"/>""")
        val provisioned = assertIs<ProvisioningResult.Provisioned>(parser.parse(xml, nowEpochMs = fixedNowMs))
        assertEquals("2001:db8::10", provisioned.config.sipProxyHost)
        assertEquals(5065, provisioned.config.sipProxyPort)
        assertFalse(provisioned.config.mlsEnabled)
    }

    @Test
    fun versionZeroAndNegativeReturnDisabledByCarrier() {
        val disabledZero = """
            <?xml version="1.0" encoding="UTF-8"?>
            <wap-provisioningdoc version="1.1">
                <characteristic type="VERS">
                    <parm name="version" value="0"/>
                    <parm name="validity" value="0"/>
                </characteristic>
            </wap-provisioningdoc>
        """.trimIndent()
        val res0 = assertIs<ProvisioningResult.DisabledByCarrier>(parser.parse(disabledZero))
        assertTrue(res0.reason.contains("version=0"))

        val disabledNeg = disabledZero.replace("""value="0"""", """value="-1"""")
        val resNeg = assertIs<ProvisioningResult.DisabledByCarrier>(parser.parse(disabledNeg))
        assertTrue(resNeg.reason.contains("version=-1"))
    }

    @Test
    fun rejectsMalformedTruncatedAndCleartextXmlSafely() {
        val cases = listOf(
            "",
            "   ",
            "<not-wap><characteristic type=\"VERS\"/></not-wap>",
            "<wap-provisioningdoc><characteristic type=\"VERS\"><parm name=\"version\" value=\"1\"",
            validRcc14Xml.replace("https://acs.ims.lab.local:8443/ft/v1/upload", "http://acs.ims.lab.local:8080/ft"),
            validRcc14Xml.replace("""<parm name="ftHttpCSURI" value="https://acs.ims.lab.local:8443/ft/v1/upload"/>""", ""),
        )
        for (badXml in cases) {
            val result = parser.parse(badXml)
            assertIs<ProvisioningResult.TransientFailure>(result, "Expected TransientFailure for: ${badXml.take(60)}")
        }
    }

    @Test
    fun rejectsXxeExternalEntityInjectionWithoutFileIo() {
        val xxePayload = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE wap-provisioningdoc [
                <!ENTITY xxe SYSTEM "file:///etc/passwd">
            ]>
            <wap-provisioningdoc version="1.1">
                <characteristic type="VERS">
                    <parm name="version" value="1"/>
                    <parm name="validity" value="3600"/>
                </characteristic>
                <characteristic type="APPLICATION">
                    <parm name="Home_network_domain_name" value="&xxe;"/>
                </characteristic>
            </wap-provisioningdoc>
        """.trimIndent()

        val result = assertIs<ProvisioningResult.TransientFailure>(parser.parse(xxePayload))
        assertTrue(
            result.message.contains("DOCTYPE", ignoreCase = true) ||
                result.message.contains("Security", ignoreCase = true),
            "Unexpected error message: ${result.message}",
        )
    }

    @Test
    fun rejectsBillionLaughsEntityExpansionAttackInstantly() {
        val billionLaughs = """
            <?xml version="1.0"?>
            <!DOCTYPE lolz [
                <!ENTITY lol "lol">
                <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
                <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
                <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
                <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
                <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
                <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
                <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
                <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
            ]>
            <wap-provisioningdoc>
                <characteristic type="VERS">
                    <parm name="version" value="&lol9;"/>
                </characteristic>
            </wap-provisioningdoc>
        """.trimIndent()

        val startNs = System.nanoTime()
        val result = assertIs<ProvisioningResult.TransientFailure>(parser.parse(billionLaughs))
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
        assertTrue(elapsedMs < 1_000L, "Billion laughs rejection took too long: ${elapsedMs}ms")
        assertTrue(result.message.contains("DOCTYPE", ignoreCase = true))
    }

    @Test
    fun rejectsOversizedPayloadAndExcessiveNestingDepth() {
        val hugePayload = "<wap-provisioningdoc>" + "A".repeat(WapProvisioningParser.MAX_XML_BYTES + 1024) + "</wap-provisioningdoc>"
        assertIs<ProvisioningResult.TransientFailure>(parser.parse(hugePayload))

        val deepXml = buildString {
            append("<wap-provisioningdoc>")
            repeat(40) { append("""<characteristic type="NEST">""") }
            append("""<parm name="version" value="1"/>""")
            repeat(40) { append("</characteristic>") }
            append("</wap-provisioningdoc>")
        }
        assertIs<ProvisioningResult.TransientFailure>(parser.parse(deepXml))
    }
}
