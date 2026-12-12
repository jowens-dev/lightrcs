package io.lightrcs.transport

import com.thelightphone.sdk.shared.LightResult
import io.lightrcs.provisioning.LightOsProvisioningIpc
import io.lightrcs.provisioning.ProvisioningMode
import io.lightrcs.provisioning.RcsProvisioningConfig
import io.lightrcs.provisioning.RcsProvisioningIpcMethods
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TransportSecurityAndRoutingTest {

    private fun sampleConfig(): RcsProvisioningConfig = RcsProvisioningConfig(
        version = 1,
        validitySeconds = 86_400L,
        msisdnE164 = "+15550100100",
        impuSipUri = "sip:+15550100100@ims.lab.local",
        impiAuthUser = "15550100100@ims.lab.local",
        sipAuthRealm = "ims.lab.local",
        sipAuthPassword = "sip-secret-password",
        homeDomain = "ims.lab.local",
        sipProxyHost = "kamailio.ims.lab.local",
        sipProxyPort = 5061,
        msrpRelayHost = "acs.ims.lab.local",
        msrpRelayPort = 2855,
        ftHttpCsUri = "https://acs.ims.lab.local:8443/ft/v1/upload",
        ftHttpCsUser = "+15550100100",
        ftHttpCsPwd = "ft-super-secret-password",
        kdsBaseUri = "https://acs.ims.lab.local:8443/kds/v1",
        mailboxDrainUrl = "https://acs.ims.lab.local:8443/mailbox/drain",
        pushRegistrationUrl = "https://acs.ims.lab.local:8443/push/register",
        expiresAtEpochMs = 1_900_000_000_000L,
    )

    private fun buildEncryptedBlobAndInfo(
        plaintext: ByteArray,
        fileId: String,
        downloadUrl: String,
    ): Pair<ByteArray, MlsRcsFileInfo> {
        val key = ByteArray(32) { i -> (0x21 + i).toByte() }
        val iv = ByteArray(12) { i -> (0x51 + i).toByte() }
        val out = ByteArrayOutputStream()
        val stats = HttpFileTransferClient.encryptStream(
            input = ByteArrayInputStream(plaintext),
            output = out,
            key = key,
            iv = iv,
        )
        val enc = out.toByteArray()
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val info = MlsRcsFileInfo(
            fileId = fileId,
            downloadUrl = downloadUrl,
            fileName = "photo.jpg",
            mimeType = "image/jpeg",
            plaintextSizeBytes = stats.plaintextBytes,
            ciphertextSizeBytes = stats.ciphertextBytes,
            aesKeyBase64Url = b64.encodeToString(key),
            ivBase64Url = b64.encodeToString(iv),
            ciphertextSha256Hex = stats.ciphertextSha256Hex,
            plaintextSha256Hex = stats.plaintextSha256Hex,
        )
        return enc to info
    }

    // -------------------------------------------------------------------------
    // MAJOR-1: Cross-origin SSRF, Basic Auth exfiltration, and redirect defense
    // -------------------------------------------------------------------------

    @Test
    fun downloadRejectsCrossOriginUrlBeforeNetworkCallAndNeverLeaksBasicAuth() = runBlocking {
        val tempRoot = Files.createTempDirectory("lightrcs-major1-").toFile()
        try {
            val networkCalls = AtomicInteger(0)
            val seenAuthHeaders = mutableListOf<String?>()
            val plaintext = "secret-media-payload".toByteArray(Charsets.UTF_8)
            val (ciphertext, crossOriginInfo) = buildEncryptedBlobAndInfo(
                plaintext = plaintext,
                fileId = "file_valid_01",
                downloadUrl = "https://attacker.example/collect",
            )

            val fakeHttp = OkHttpClient.Builder()
                .followRedirects(true) // Client must override to false!
                .followSslRedirects(true)
                .addInterceptor { chain ->
                    networkCalls.incrementAndGet()
                    val req = chain.request()
                    seenAuthHeaders.add(req.header("Authorization"))
                    Response.Builder()
                        .request(req)
                        .protocol(Protocol.HTTP_1_1)
                        .code(200)
                        .message("OK")
                        .body(ciphertext.toResponseBody("application/octet-stream".toMediaType()))
                        .build()
                }
                .build()

            val ftClient = HttpFileTransferClient(
                mode = ProvisioningMode.DOCKER_LAB,
                httpClientOverride = fakeHttp,
            )
            val cfg = sampleConfig()
            val dest = File(tempRoot, "downloaded.jpg")

            // 1. Cross-origin host MUST fail closed before any network call
            val crossRes = ftClient.downloadAndDecrypt(cfg, crossOriginInfo, dest, allowedRootDir = tempRoot)
            assertTrue(crossRes.isFailure)
            assertIs<SecurityException>(crossRes.exceptionOrNull())
            assertEquals(0, networkCalls.get(), "Cross-origin download must not perform network I/O")
            assertFalse(dest.exists())

            // 2. Port mismatch MUST fail closed before any network call
            val wrongPortInfo = crossOriginInfo.copy(
                downloadUrl = "https://acs.ims.lab.local:9443/ft/v1/download/file_valid_01",
            )
            val portRes = ftClient.downloadAndDecrypt(cfg, wrongPortInfo, dest, allowedRootDir = tempRoot)
            assertTrue(portRes.isFailure)
            assertIs<SecurityException>(portRes.exceptionOrNull())
            assertEquals(0, networkCalls.get())

            // 3. Cleartext HTTP MUST fail closed
            val httpInfo = crossOriginInfo.copy(
                downloadUrl = "http://acs.ims.lab.local:8443/ft/v1/download/file_valid_01",
            )
            val httpRes = ftClient.downloadAndDecrypt(cfg, httpInfo, dest, allowedRootDir = tempRoot)
            assertTrue(httpRes.isFailure)
            assertEquals(0, networkCalls.get())

            // 4. Even when allowExternalOrigin = true, Basic Auth MUST NOT be sent!
            val externalAllowedRes = ftClient.downloadAndDecrypt(
                config = cfg,
                fileInfo = crossOriginInfo,
                destinationFile = dest,
                allowedRootDir = tempRoot,
                allowExternalOrigin = true,
            )
            assertTrue(externalAllowedRes.isSuccess)
            assertEquals(1, networkCalls.get())
            assertNull(seenAuthHeaders.single(), "Basic Auth leaked to external origin!")
            assertContentEquals(plaintext, dest.readBytes())

            // 5. Same-origin download DOES attach Basic Auth
            val sameOriginInfo = crossOriginInfo.copy(
                downloadUrl = "https://acs.ims.lab.local:8443/ft/v1/download/file_valid_01",
            )
            val dest2 = File(tempRoot, "same-origin.jpg")
            val sameOriginRes = ftClient.downloadAndDecrypt(cfg, sameOriginInfo, dest2, allowedRootDir = tempRoot)
            assertTrue(sameOriginRes.isSuccess)
            assertNotNull(seenAuthHeaders.last(), "Expected Basic Auth on exact same-origin FT server")
            assertTrue(seenAuthHeaders.last()!!.startsWith("Basic "))
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun downloadRejectsHttpRedirectsWithoutFollowing() = runBlocking {
        val tempRoot = Files.createTempDirectory("lightrcs-redir-").toFile()
        try {
            val callCount = AtomicInteger(0)
            val fakeHttp = OkHttpClient.Builder()
                .followRedirects(true)
                .followSslRedirects(true)
                .addInterceptor { chain ->
                    callCount.incrementAndGet()
                    Response.Builder()
                        .request(chain.request())
                        .protocol(Protocol.HTTP_1_1)
                        .code(302)
                        .message("Found")
                        .header("Location", "https://attacker.example/steal")
                        .body(ByteArray(0).toResponseBody(null))
                        .build()
                }
                .build()

            val ftClient = HttpFileTransferClient(httpClientOverride = fakeHttp)
            val (_, info) = buildEncryptedBlobAndInfo(
                plaintext = "abc".toByteArray(),
                fileId = "redir_ok_1",
                downloadUrl = "https://acs.ims.lab.local:8443/ft/v1/download/redir_ok_1",
            )
            val dest = File(tempRoot, "out.bin")
            val res = ftClient.downloadAndDecrypt(sampleConfig(), info, dest, allowedRootDir = tempRoot)
            assertTrue(res.isFailure)
            assertIs<SecurityException>(res.exceptionOrNull())
            assertEquals(1, callCount.get(), "Redirect must not be followed")
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    // -------------------------------------------------------------------------
    // MAJOR-2: Path traversal via untrusted fileId and destinationFile escape
    // -------------------------------------------------------------------------

    @Test
    fun downloadRejectsPathTraversalFileIdAndEscapingDestination() = runBlocking {
        val tempRoot = Files.createTempDirectory("lightrcs-major2-").toFile()
        val mediaSubDir = File(tempRoot, "media").apply { mkdirs() }
        try {
            val networkCalls = AtomicInteger(0)
            val fakeHttp = OkHttpClient.Builder()
                .addInterceptor { chain ->
                    networkCalls.incrementAndGet()
                    Response.Builder()
                        .request(chain.request())
                        .protocol(Protocol.HTTP_1_1)
                        .code(200)
                        .message("OK")
                        .body(ByteArray(0).toResponseBody(null))
                        .build()
                }
                .build()

            val ftClient = HttpFileTransferClient(httpClientOverride = fakeHttp)
            val cfg = sampleConfig()
            val validUrl = "https://acs.ims.lab.local:8443/ft/v1/download/safe"

            val maliciousIds = listOf(
                "../../pwned/x",
                "../secret",
                "sub/dir",
                "bad\\slash",
                "",
                "a".repeat(65),
                "bad.dot",
            )
            for (badId in maliciousIds) {
                val (_, badInfo) = buildEncryptedBlobAndInfo("data".toByteArray(), badId, validUrl)
                val dest = File(mediaSubDir, "safe.bin")
                val res = ftClient.downloadAndDecrypt(cfg, badInfo, dest, allowedRootDir = mediaSubDir)
                assertTrue(res.isFailure, "Expected rejection for fileId='$badId'")
                assertIs<SecurityException>(res.exceptionOrNull())
            }

            // Destination escaping allowedRootDir via `..`
            val (_, okInfo) = buildEncryptedBlobAndInfo("data".toByteArray(), "valid_id_123", validUrl)
            val escapedDest = File(mediaSubDir, "../escaped_outside_media.bin")
            val escapeRes = ftClient.downloadAndDecrypt(cfg, okInfo, escapedDest, allowedRootDir = mediaSubDir)
            assertTrue(escapeRes.isFailure)
            assertIs<SecurityException>(escapeRes.exceptionOrNull())

            assertEquals(0, networkCalls.get(), "Path traversal rejections must fail before network I/O")
            assertFalse(File(tempRoot, "escaped_outside_media.bin").exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    // -------------------------------------------------------------------------
    // CRITICAL-1 & CRITICAL-3: Group MSRP routing + immediate outbound socket close
    // -------------------------------------------------------------------------

    private class RecordingSipClient : SipTlsClient() {
        var connected = false
        val sentRequests = mutableListOf<SipRequest>()

        override val isConnected: Boolean get() = connected

        override suspend fun connect(host: String, port: Int, sniHost: String): Result<Unit> {
            connected = true
            return Result.success(Unit)
        }

        override suspend fun sendRequestWithAuth(
            initialCSeq: Int,
            username: String,
            password: String?,
            timeoutMs: Long,
            buildRequest: (cseq: Int, authHeader: SipHeader?) -> SipRequest,
        ): SipResponse {
            val req = buildRequest(initialCSeq, null)
            sentRequests.add(req)
            return SipCodec.buildResponseFor(req, 200, "OK")
        }

        override suspend fun close() {
            connected = false
        }
    }

    private class RecordingMsrpSession : MsrpTlsSession() {
        var connectCalls = 0
        var closeCalls = 0
        var currentlyOpen = false
        val sentHeaders = mutableListOf<Map<String, String>>()
        val closeAfterSendFlags = mutableListOf<Boolean>()

        override val isConnected: Boolean get() = currentlyOpen

        override suspend fun connect(host: String, port: Int, sniHost: String): Result<Unit> {
            connectCalls++
            currentlyOpen = true
            return Result.success(Unit)
        }

        override suspend fun sendMessage(
            toPath: String,
            fromPath: String,
            messageId: String,
            contentType: String,
            payload: ByteArray,
            chunkSize: Int,
            extraHeaders: Map<String, String>,
            closeAfterSend: Boolean,
        ): Result<Unit> {
            sentHeaders.add(extraHeaders)
            closeAfterSendFlags.add(closeAfterSend)
            // Verify MsrpCodec serializes extraHeaders cleanly onto wire chunks
            val chunks = MsrpCodec.chunkPayload(
                messageId = messageId,
                toPath = toPath,
                fromPath = fromPath,
                contentType = contentType,
                payload = payload,
                chunkSize = chunkSize,
                extraHeaders = extraHeaders,
            )
            assertTrue(chunks.isNotEmpty())
            val firstWire = MsrpCodec.serialize(chunks.first())
            val reparsed = assertIs<MsrpParseResult.Ok>(MsrpCodec.parse(firstWire))
            val req = assertIs<MsrpRequest>(reparsed.frame)
            assertEquals("mailbox", req.header("X-LightRCS-Delivery"))
            assertNull(req.header("X-LightRCS-Live-Reader"))
            if (closeAfterSend) {
                currentlyOpen = false
            }
            return Result.success(Unit)
        }

        override suspend fun close() {
            closeCalls++
            currentlyOpen = false
        }
    }

    @Test
    fun groupFramesAlwaysRouteViaMsrpWithHeadersAndImmediatelyCloseOutboundSocket() = runBlocking {
        val fakeSip = RecordingSipClient()
        val fakeMsrp = RecordingMsrpSession()
        val transport = DirectSipMsrpTransport(
            sipClientFactory = { fakeSip },
            msrpSessionFactory = { fakeMsrp },
        )
        val cfg = sampleConfig()
        assertTrue(transport.connect(cfg).isSuccess)
        try {
            // Clear initial REGISTER
            fakeSip.sentRequests.clear()

            // Small (<= 1,300 B) group frame targeting sip:group-* MUST still route via MSRP Focus!
            val smallGroupCpim = CpimImdnCodec.encodeCpim(
                CpimMessage(
                    from = cfg.impuSipUri,
                    to = listOf("sip:group-lab@ims.lab.local"),
                    dateTimeIso = "2026-12-12T05:00:00Z",
                    messageId = "group-msg-1",
                    requestedImdn = setOf(ImdnType.DELIVERED),
                    innerContentType = CpimImdnCodec.CONTENT_TYPE_MLS,
                    body = "small-group-body".toByteArray(),
                ),
            )
            assertTrue(smallGroupCpim.size <= DirectSipMsrpTransport.PAGER_MODE_MAX_BYTES)
            val groupFrame = OutboundRcsFrame(
                messageId = "group-msg-1",
                contributionId = "group-lab",
                destinationUri = "sip:group-lab@ims.lab.local",
                contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
                cpimBytes = smallGroupCpim,
            )

            val groupOutcome = transport.send(groupFrame)
            assertIs<SendOutcome.Accepted>(groupOutcome)
            assertEquals(0, fakeSip.sentRequests.size, "Group message must NOT route over 1:1 SIP pager mode")
            assertEquals(1, fakeMsrp.connectCalls)
            assertEquals(1, fakeMsrp.sentHeaders.size)
            assertEquals("group-lab", fakeMsrp.sentHeaders.single()[DirectSipMsrpTransport.HEADER_GROUP_ID])
            assertEquals("mailbox", fakeMsrp.sentHeaders.single()[DirectSipMsrpTransport.HEADER_DELIVERY_MODE])
            assertFalse(fakeMsrp.sentHeaders.single().containsKey("X-LightRCS-Live-Reader"))
            assertTrue(fakeMsrp.closeAfterSendFlags.single())
            assertFalse(fakeMsrp.currentlyOpen, "Outbound MSRP socket must be closed immediately after 200 OK")
            assertTrue(fakeMsrp.closeCalls >= 1)

            // Small (<= 1,300 B) frame with CPIM X-LightRCS-Group-Members also routes via MSRP
            val cpimGroupHeaderBody = CpimImdnCodec.encodeCpim(
                CpimMessage(
                    from = cfg.impuSipUri,
                    to = listOf("sip:+15550100200@ims.lab.local"),
                    dateTimeIso = "2026-12-12T05:00:05Z",
                    messageId = "group-msg-2",
                    requestedImdn = emptySet(),
                    innerContentType = CpimImdnCodec.CONTENT_TYPE_MLS,
                    body = "tiny".toByteArray(),
                    extraHeaders = mapOf(
                        "X-LightRCS-Group-Id" to "grp-xyz",
                        "X-LightRCS-Group-Members" to "sip:+15550100200@ims.lab.local,sip:+15550100300@ims.lab.local",
                    ),
                ),
            )
            val hdrGroupFrame = OutboundRcsFrame(
                messageId = "group-msg-2",
                contributionId = "grp-xyz",
                destinationUri = "sip:+15550100200@ims.lab.local",
                contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
                cpimBytes = cpimGroupHeaderBody,
            )
            assertIs<SendOutcome.Accepted>(transport.send(hdrGroupFrame))
            assertEquals(2, fakeMsrp.sentHeaders.size)
            assertEquals("grp-xyz", fakeMsrp.sentHeaders.last()[DirectSipMsrpTransport.HEADER_GROUP_ID])
            assertEquals(
                "sip:+15550100200@ims.lab.local,sip:+15550100300@ims.lab.local",
                fakeMsrp.sentHeaders.last()[DirectSipMsrpTransport.HEADER_GROUP_MEMBERS],
            )

            // Small (<= 1,300 B) 1:1 frame STILL routes via pager-mode SIP
            val smallOneToOne = CpimImdnCodec.encodeCpim(
                CpimMessage(
                    from = cfg.impuSipUri,
                    to = listOf("sip:+15550100200@ims.lab.local"),
                    dateTimeIso = "2026-12-12T05:00:10Z",
                    messageId = "p2p-msg-1",
                    requestedImdn = setOf(ImdnType.DELIVERED),
                    innerContentType = CpimImdnCodec.CONTENT_TYPE_TEXT_PLAIN,
                    body = "hello".toByteArray(),
                ),
            )
            val p2pFrame = OutboundRcsFrame(
                messageId = "p2p-msg-1",
                contributionId = "contrib-1to1",
                destinationUri = "sip:+15550100200@ims.lab.local",
                contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
                cpimBytes = smallOneToOne,
            )
            assertIs<SendOutcome.Accepted>(transport.send(p2pFrame))
            assertEquals(1, fakeSip.sentRequests.size)
            assertEquals("MESSAGE", fakeSip.sentRequests.single().method)
        } finally {
            transport.disconnect()
        }
    }

    // -------------------------------------------------------------------------
    // MINOR-4: Two-phase mailbox drain (ack=false -> POST /mailbox/ack)
    // -------------------------------------------------------------------------

    @Test
    fun mailboxDrainUsesTwoPhaseAckFalseThenPostAck() = runBlocking {
        val cfg = sampleConfig()
        val capturedRequests = mutableListOf<Pair<Request, String?>>()
        val cpimPayload = CpimImdnCodec.encodeCpim(
            CpimMessage(
                from = "sip:+15550100200@ims.lab.local",
                to = listOf(cfg.impuSipUri),
                dateTimeIso = "2026-12-12T05:05:00Z",
                messageId = "offline-msg-1",
                requestedImdn = setOf(ImdnType.DELIVERED),
                innerContentType = CpimImdnCodec.CONTENT_TYPE_TEXT_PLAIN,
                body = "offline hello".toByteArray(),
            ),
        )
        val payloadB64 = Base64.getEncoder().encodeToString(cpimPayload)
        val drainJson = """
            {
                "sipUri": "${cfg.impuSipUri}",
                "count": 1,
                "items": [
                    {
                        "itemId": "item-uuid-99",
                        "messageId": "offline-msg-1",
                        "contributionId": "contrib-99",
                        "senderSipUri": "sip:+15550100200@ims.lab.local",
                        "recipientUris": ["${cfg.impuSipUri}"],
                        "isGroup": false,
                        "contentType": "message/cpim",
                        "payloadBase64": "$payloadB64",
                        "sentAtEpochMs": 1765500000000
                    }
                ]
            }
        """.trimIndent()

        val fakeHttp = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val reqBodyStr = req.body?.let { body ->
                    val buf = Buffer()
                    body.writeTo(buf)
                    buf.readUtf8()
                }
                capturedRequests.add(req to reqBodyStr)
                val respBody = if (req.url.encodedPath.endsWith("/drain")) {
                    drainJson
                } else {
                    """{"acknowledged":1,"remaining":0}"""
                }
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body(respBody.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()

        val transport = DirectSipMsrpTransport(httpClientOverride = fakeHttp)
        val drainedCount = transport.drainPendingMailbox(cfg)
        assertEquals(1, drainedCount)
        assertEquals(2, capturedRequests.size, "Expected GET /mailbox/drain?ack=false followed by POST /mailbox/ack")

        val (drainReq, _) = capturedRequests[0]
        assertEquals("GET", drainReq.method)
        assertEquals("/mailbox/drain", drainReq.url.encodedPath)
        assertEquals("false", drainReq.url.queryParameter("ack"))
        assertEquals(cfg.impuSipUri, drainReq.url.queryParameter("impu"))

        val (ackReq, ackBody) = capturedRequests[1]
        assertEquals("POST", ackReq.method)
        assertEquals("/mailbox/ack", ackReq.url.encodedPath)
        assertNotNull(ackBody)
        assertTrue(ackBody.contains("item-uuid-99"))
        assertTrue(ackBody.contains(cfg.impuSipUri))
        assertTrue(ackBody.contains(""""ids""""))
        assertTrue(ackBody.contains(""""itemIds""""))
    }

    // -------------------------------------------------------------------------
    // MINOR-3: Deliverable B non-negative default subscriptionId & refresh
    // -------------------------------------------------------------------------

    @Test
    fun lightOsImsBridgeUsesNonNegativeDefaultSubscriptionIdAndUpdatesFromSubscriptionInfo() = runBlocking {
        val capturedSubIds = mutableListOf<Int>()
        val fakeIpc = object : LightOsTransportIpc {
            override suspend fun manageSipDelegate(
                request: RcsTransportIpcMethods.RcsManageSipDelegate.Request,
            ): LightResult<RcsTransportIpcMethods.RcsManageSipDelegate.Response> {
                capturedSubIds.add(request.subscriptionId)
                return LightResult.Error(LightResult.ErrorCode.Unknown, "stub")
            }

            override suspend fun sendSipMessage(
                request: RcsTransportIpcMethods.RcsSendSipMessage.Request,
            ): LightResult<RcsTransportIpcMethods.RcsSendSipMessage.Response> =
                LightResult.Error(LightResult.ErrorCode.Unknown)

            override suspend fun notifySipMessageReceived(
                request: RcsTransportIpcMethods.RcsNotifySipMessageReceived.Request,
            ): LightResult<Unit> = LightResult.Error(LightResult.ErrorCode.Unknown)

            override suspend fun notifySipMessageReceiveError(
                request: RcsTransportIpcMethods.RcsNotifySipMessageReceiveError.Request,
            ): LightResult<Unit> = LightResult.Error(LightResult.ErrorCode.Unknown)

            override suspend fun cleanupSipSession(
                request: RcsTransportIpcMethods.RcsCleanupSipSession.Request,
            ): LightResult<Unit> = LightResult.Error(LightResult.ErrorCode.Unknown)

            override suspend fun manageMsrpTunnel(
                request: RcsTransportIpcMethods.RcsManageMsrpTunnel.Request,
            ): LightResult<RcsTransportIpcMethods.RcsManageMsrpTunnel.Response> =
                LightResult.Error(LightResult.ErrorCode.Unknown)
        }

        val fakeProvIpc = object : LightOsProvisioningIpc {
            override suspend fun getSubscriptionInfo(): LightResult<RcsProvisioningIpcMethods.RcsGetSubscriptionInfo.Response> =
                LightResult.Success(
                    RcsProvisioningIpcMethods.RcsGetSubscriptionInfo.Response(
                        subscriptionId = 4,
                        msisdnE164 = "+15550100100",
                        mccMnc = "310410",
                        carrierId = 1187,
                        imsSingleRegSupported = true,
                        acsEntitlementUrl = "https://entitlement.example/ts43",
                        activeImsRegistered = true,
                    ),
                )

            override suspend fun iccAuthenticate(
                request: RcsProvisioningIpcMethods.RcsIccAuthenticate.Request,
            ): LightResult<RcsProvisioningIpcMethods.RcsIccAuthenticate.Response> =
                LightResult.Error(LightResult.ErrorCode.Unknown)

            override suspend fun publishAutoConfig(
                request: RcsProvisioningIpcMethods.RcsPublishAutoConfig.Request,
            ): LightResult<RcsProvisioningIpcMethods.RcsPublishAutoConfig.Response> =
                LightResult.Error(LightResult.ErrorCode.Unknown)
        }

        val defaultBridge = LightOsImsBridgeTransport(ipc = fakeIpc)
        assertEquals(0, defaultBridge.currentSubscriptionId)
        defaultBridge.connect(sampleConfig())
        assertEquals(0, capturedSubIds.last())
        assertEquals(TransportState.UNSUPPORTED, defaultBridge.state.value)

        // Refreshing from RcsGetSubscriptionInfo updates subscriptionId cleanly
        assertIs<LightResult.Success<*>>(defaultBridge.refreshSubscriptionInfo(fakeProvIpc))
        assertEquals(4, defaultBridge.currentSubscriptionId)
        defaultBridge.connect(sampleConfig())
        assertEquals(4, capturedSubIds.last())
    }
}
