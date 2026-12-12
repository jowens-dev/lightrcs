package io.lightrcs.transport

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SipMsrpCpimFuzzTest {

    @Test
    fun sipRequestAndResponseRoundtripWithBinaryBodyAndCompactHeaders() {
        val binaryBody = ByteArray(256) { it.toByte() } + "\r\n\r\nMLS-END".toByteArray(Charsets.US_ASCII)
        val req = SipCodec.buildMessageRequest(
            destinationUri = "sip:+15550100200@ims.lab.local",
            fromSipUri = "sip:+15550100100@ims.lab.local",
            localContactHost = "10.0.2.15",
            localContactPort = 5061,
            callId = "call-123@ims.lab.local",
            cseq = 1,
            contributionId = "contrib-abc",
            contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
            body = binaryBody,
        )
        val wire = SipCodec.serialize(req)
        // Prepend RFC 5626 CRLF keepalive ping before the SIP message.
        val withKeepalive = "\r\n\r\n".toByteArray(Charsets.US_ASCII) + wire
        val parsed = assertIs<SipParseResult.Ok>(SipCodec.parse(withKeepalive))
        assertEquals(withKeepalive.size, parsed.bytesConsumed)
        val decodedReq = assertIs<SipRequest>(parsed.message)
        assertEquals("MESSAGE", decodedReq.method)
        assertEquals("call-123@ims.lab.local", decodedReq.callId)
        assertEquals("contrib-abc", decodedReq.header("Contribution-ID"))
        assertContentEquals(binaryBody, decodedReq.body)

        // Compact header & folded header parsing
        val compactSip = (
            "SIP/2.0 200 OK\r\n" +
                "v: SIP/2.0/TLS 10.0.2.15:5061;branch=z9hG4bK123\r\n" +
                "f: <sip:+15550100100@ims.lab.local>;tag=aaa\r\n" +
                "t: <sip:+15550100200@ims.lab.local>;tag=bbb\r\n" +
                "i: call-compact-1\r\n" +
                "CSeq: 2\r\n" +
                " REGISTER\r\n" +
                "l: 0\r\n\r\n"
            ).toByteArray(Charsets.ISO_8859_1)
        val compactParsed = assertIs<SipParseResult.Ok>(SipCodec.parse(compactSip))
        val resp = assertIs<SipResponse>(compactParsed.message)
        assertEquals(200, resp.statusCode)
        assertEquals("call-compact-1", resp.callId)
        assertEquals("2 REGISTER", resp.cseq)
    }

    @Test
    fun sipDigestAuthMatchesRfc2617VectorAndSupportsSha256() {
        // Exact RFC 2617 Section 3.5 test vector
        val challengeHeader =
            """Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""""
        val challenge = assertNotNull(SipCodec.parseDigestChallenge(challengeHeader))
        assertEquals("testrealm@host.com", challenge.realm)
        assertEquals("MD5", challenge.algorithm)

        val authHeader = SipCodec.buildDigestAuthorization(
            challenge = challenge,
            username = "Mufasa",
            password = "Circle Of Life",
            method = "GET",
            uri = "/dir/index.html",
            cnonce = "0a4f113b",
            nc = "00000001",
        )
        assertTrue(
            authHeader.contains("""response="6629fae49393a05397450978507c4ef1""""),
            "RFC 2617 MD5 vector mismatch: $authHeader",
        )
        assertTrue(authHeader.contains("qop=auth"))
        assertTrue(authHeader.contains("""opaque="5ccc069c403ebaf9f0171e9517f40e41""""))

        // SHA-256 Digest auth check
        val shaChallenge = assertNotNull(
            SipCodec.parseDigestChallenge(
                """Digest realm="ims.lab.local", nonce="deadbeef", algorithm=SHA-256, qop="auth"""",
            ),
        )
        val shaAuth = SipCodec.buildDigestAuthorization(
            challenge = shaChallenge,
            username = "15550100100@ims.lab.local",
            password = "secret",
            method = "REGISTER",
            uri = "sip:ims.lab.local",
            cnonce = "11223344",
            nc = "00000001",
        )
        assertTrue(shaAuth.contains("algorithm=SHA-256"))
        val respHex = Regex("""response="([0-9a-f]+)"""").find(shaAuth)?.groupValues?.get(1)
        assertNotNull(respHex)
        assertEquals(64, respHex.length)
    }

    @Test
    fun sipRejectsOversizedHeadersAndConflictingContentLength() {
        val hugeHeader = (
            "MESSAGE sip:bob@ims.lab.local SIP/2.0\r\n" +
                "X-Pad: " + "A".repeat(SipCodec.MAX_HEADER_SECTION_BYTES + 128) + "\r\n\r\n"
            ).toByteArray(Charsets.ISO_8859_1)
        assertIs<SipParseResult.Malformed>(SipCodec.parse(hugeHeader))

        val conflictingCl = (
            "MESSAGE sip:bob@ims.lab.local SIP/2.0\r\n" +
                "Content-Length: 5\r\n" +
                "Content-Length: 10\r\n\r\n1234567890"
            ).toByteArray(Charsets.ISO_8859_1)
        assertIs<SipParseResult.Malformed>(SipCodec.parse(conflictingCl))

        val truncatedBody = (
            "MESSAGE sip:bob@ims.lab.local SIP/2.0\r\n" +
                "Content-Length: 20\r\n\r\nshort"
            ).toByteArray(Charsets.ISO_8859_1)
        assertIs<SipParseResult.Incomplete>(SipCodec.parse(truncatedBody))
    }

    @Test
    fun msrpMultiChunkOutOfOrderReassemblyAndAbortRejection() {
        val payload = ByteArray(6_500) { i -> ((i * 37 + 13) and 0xFF).toByte() }
        val chunks = MsrpCodec.chunkPayload(
            messageId = "msg-msrp-001",
            toPath = "msrps://acs.ims.lab.local:2855/sess1;tcp",
            fromPath = "msrps://client.lab.local:2855/c1;tcp",
            contentType = CpimImdnCodec.CONTENT_TYPE_CPIM,
            payload = payload,
            chunkSize = 2_048,
        )
        assertEquals(4, chunks.size)
        assertEquals(MsrpContinuation.MORE, chunks[0].continuation)
        assertEquals(MsrpContinuation.MORE, chunks[1].continuation)
        assertEquals(MsrpContinuation.MORE, chunks[2].continuation)
        assertEquals(MsrpContinuation.COMPLETE, chunks[3].continuation)

        // Serialize every chunk, parse back, and feed OUT OF ORDER [3, 1, 1 (dup), 0, 2]
        val parsedChunks = chunks.map { chunk ->
            val wire = MsrpCodec.serialize(chunk)
            val parsed = assertIs<MsrpParseResult.Ok>(MsrpCodec.parse(wire))
            assertEquals(wire.size, parsed.bytesConsumed)
            assertIs<MsrpRequest>(parsed.frame)
        }

        val reassembler = MsrpChunkReassembler()
        assertIs<MsrpReassemblyResult.InProgress>(reassembler.accept(parsedChunks[3]))
        assertIs<MsrpReassemblyResult.InProgress>(reassembler.accept(parsedChunks[1]))
        // Duplicate chunk should be accepted idempotently
        assertIs<MsrpReassemblyResult.InProgress>(reassembler.accept(parsedChunks[1]))
        assertIs<MsrpReassemblyResult.InProgress>(reassembler.accept(parsedChunks[0]))
        val completed = assertIs<MsrpReassemblyResult.Completed>(reassembler.accept(parsedChunks[2]))
        assertEquals("msg-msrp-001", completed.messageId)
        assertEquals(CpimImdnCodec.CONTENT_TYPE_CPIM, completed.contentType)
        assertContentEquals(payload, completed.payload)
        assertEquals(0, reassembler.activeCount())

        // Abort ('#') evicts partial assembly
        val partial = MsrpRequest(
            transactionId = "txabort1",
            method = "SEND",
            headers = mapOf("Message-ID" to "abort-msg", "Byte-Range" to "1-4/100"),
            body = byteArrayOf(1, 2, 3, 4),
            continuation = MsrpContinuation.MORE,
        )
        assertIs<MsrpReassemblyResult.InProgress>(reassembler.accept(partial))
        val abortFrame = partial.copy(transactionId = "txabort2", continuation = MsrpContinuation.ABORT)
        assertIs<MsrpReassemblyResult.Aborted>(reassembler.accept(abortFrame))
        assertEquals(0, reassembler.activeCount())

        // Oversized declared total rejected without allocating memory
        val bombFrame = MsrpRequest(
            transactionId = "txbomb1",
            method = "SEND",
            headers = mapOf("Message-ID" to "bomb", "Byte-Range" to "1-4/999999999"),
            body = byteArrayOf(1, 2, 3, 4),
            continuation = MsrpContinuation.MORE,
        )
        assertIs<MsrpReassemblyResult.Rejected>(reassembler.accept(bombFrame))
    }

    @Test
    fun cpimImdnAndIsComposingRoundtripsAndXxeDefense() {
        val mlsCipherBytes = ByteArray(256) { it.toByte() } + "\r\n\r\n\u0000\u0001".toByteArray(Charsets.ISO_8859_1)
        val cpim = CpimMessage(
            from = "sip:+15550100100@ims.lab.local",
            to = listOf("sip:+15550100200@ims.lab.local"),
            dateTimeIso = "2026-12-11T21:44:22Z",
            messageId = "uuid-cpim-1",
            requestedImdn = setOf(ImdnType.DELIVERED, ImdnType.DISPLAYED),
            innerContentType = CpimImdnCodec.CONTENT_TYPE_MLS,
            body = mlsCipherBytes,
        )
        val wire = CpimImdnCodec.encodeCpim(cpim)
        val decoded = assertNotNull(CpimImdnCodec.decodeCpim(wire))
        assertEquals(cpim.from, decoded.from)
        assertEquals(cpim.to, decoded.to)
        assertEquals(cpim.messageId, decoded.messageId)
        assertEquals(cpim.requestedImdn, decoded.requestedImdn)
        assertEquals(CpimImdnCodec.CONTENT_TYPE_MLS, decoded.innerContentType)
        assertContentEquals(mlsCipherBytes, decoded.body)

        // IMDN delivered / displayed / failed
        for (type in ImdnType.entries) {
            val xml = CpimImdnCodec.encodeImdnXml(
                ImdnNotification("msg-id-42", "2026-12-11T21:45:00Z", type),
            )
            val parsedImdn = assertNotNull(
                CpimImdnCodec.decodeImdnXml(xml.toByteArray(Charsets.UTF_8)) { null },
            )
            assertEquals("msg-id-42", parsedImdn.messageId)
            assertEquals(type, parsedImdn.type)
        }

        // isComposing active / idle
        val activeXml = CpimImdnCodec.encodeIsComposingXml(true, 45)
        val activeEvent = assertNotNull(
            CpimImdnCodec.decodeIsComposingXml(activeXml.toByteArray(Charsets.UTF_8)) { null },
        )
        assertTrue(activeEvent.isComposing)
        assertEquals(45, activeEvent.refreshSeconds)

        val idleXml = CpimImdnCodec.encodeIsComposingXml(false)
        val idleEvent = assertNotNull(
            CpimImdnCodec.decodeIsComposingXml(idleXml.toByteArray(Charsets.UTF_8)) { null },
        )
        assertFalse(idleEvent.isComposing)

        // XXE rejected in IMDN & isComposing XML
        val xxeImdn = """<!DOCTYPE imdn [<!ENTITY x SYSTEM "file:///etc/passwd">]><imdn><message-id>&x;</message-id></imdn>"""
        assertNull(CpimImdnCodec.decodeImdnXml(xxeImdn.toByteArray(Charsets.UTF_8)) { null })
        assertNull(CpimImdnCodec.decodeIsComposingXml(xxeImdn.toByteArray(Charsets.UTF_8)) { null })
    }

    @Test
    fun httpFileTransferStreamingAesGcmRoundtripAndTamperRejection() {
        val random = Random(9420L)
        // 160 KiB payload spanning 3 x 64 KiB streaming chunks
        val plaintext = ByteArray(160 * 1024 + 137).also { random.nextBytes(it) }
        val key = ByteArray(32).also { random.nextBytes(it) }
        val iv = ByteArray(12).also { random.nextBytes(it) }

        val encryptedOut = ByteArrayOutputStream()
        val encStats = HttpFileTransferClient.encryptStream(
            input = ByteArrayInputStream(plaintext),
            output = encryptedOut,
            key = key,
            iv = iv,
        )
        val ciphertext = encryptedOut.toByteArray()
        assertEquals(plaintext.size.toLong(), encStats.plaintextBytes)
        assertEquals(plaintext.size.toLong() + 16L, encStats.ciphertextBytes)

        val decryptedOut = ByteArrayOutputStream()
        val decStats = HttpFileTransferClient.decryptStream(
            input = ByteArrayInputStream(ciphertext),
            output = decryptedOut,
            key = key,
            iv = iv,
            expectedCiphertextSha256Hex = encStats.ciphertextSha256Hex,
            expectedPlaintextSha256Hex = encStats.plaintextSha256Hex,
        )
        assertContentEquals(plaintext, decryptedOut.toByteArray())
        assertEquals(encStats.plaintextSha256Hex, decStats.plaintextSha256Hex)

        // Flip 1 bit in ciphertext -> must fail GCM tag verification
        val tampered = ciphertext.copyOf()
        tampered[tampered.size / 2] = (tampered[tampered.size / 2].toInt() xor 0x01).toByte()
        assertFailsWith<IOException> {
            HttpFileTransferClient.decryptStream(
                input = ByteArrayInputStream(tampered),
                output = ByteArrayOutputStream(),
                key = key,
                iv = iv,
            )
        }

        // GSMA FT-HTTP XML parse
        val ftXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <file xmlns="urn:gsma:params:xml:ns:rcs:rcs:fthttp">
                <file-info type="file">
                    <file-size>163977</file-size>
                    <file-name>voice.m4a</file-name>
                    <content-type>audio/mp4</content-type>
                    <data url="https://acs.ims.lab.local:8443/ft/v1/download/abc" until="2026-12-12T00:00:00Z"/>
                </file-info>
            </file>
        """.trimIndent()
        val parsedFt = assertNotNull(HttpFileTransferClient.parseGsmaFtHttpXml(ftXml) { null })
        assertEquals("https://acs.ims.lab.local:8443/ft/v1/download/abc", parsedFt.downloadUrl)
        assertEquals("voice.m4a", parsedFt.fileName)
        assertEquals("audio/mp4", parsedFt.mimeType)
        assertEquals(163_977L, parsedFt.fileSizeBytes)
    }

    @Test
    fun randomizedBoundaryFuzzingProducesZeroUncaughtExceptions() {
        val rng = Random(20261211L)
        val corpus = listOf(
            ByteArray(0),
            byteArrayOf(0),
            "\r\n\r\n".toByteArray(),
            "MSRP ".toByteArray(),
            "SIP/2.0 999 \r\n\r\n".toByteArray(),
            "MESSAGE sip:x SIP/2.0\r\nContent-Length: -1\r\n\r\n".toByteArray(),
            "MESSAGE sip:x SIP/2.0\r\nContent-Length: 9999999999999\r\n\r\n".toByteArray(),
            "MSRP tx1 SEND\r\nByte-Range: 10-5/10\r\n\r\nabc\r\n-------tx1$\r\n".toByteArray(),
            "From: <sip:a@b>\r\n\r\nContent-Type: text/plain\r\nContent-Length: 9999\r\n\r\nhi".toByteArray(),
        )

        fun fuzzOnce(input: ByteArray) {
            SipCodec.parse(input)
            MsrpCodec.parse(input)
            CpimImdnCodec.decodeCpim(input)
            CpimImdnCodec.decodeImdnXml(input) { null }
            CpimImdnCodec.decodeIsComposingXml(input) { null }
        }

        corpus.forEach(::fuzzOnce)

        repeat(300) { iter ->
            val len = when (iter % 5) {
                0 -> rng.nextInt(16)
                1 -> rng.nextInt(256)
                2 -> rng.nextInt(2_048)
                3 -> 64 + rng.nextInt(512)
                else -> rng.nextInt(4_096)
            }
            val bytes = ByteArray(len)
            rng.nextBytes(bytes)
            // Inject occasional CRLF/MSRP/SIP prefixes to exercise deeper parser branches
            if (len > 32 && iter % 3 == 0) {
                val prefix = when (iter % 9) {
                    0 -> "SIP/2.0 200 OK\r\nContent-Length: 10\r\n\r\n"
                    3 -> "MSRP abc123 SEND\r\nByte-Range: 1-5/10\r\n\r\n"
                    else -> "From: <sip:a@b>\r\n\r\nContent-Type: message/mls\r\n\r\n"
                }.toByteArray(Charsets.ISO_8859_1)
                val copyLen = minOf(prefix.size, bytes.size)
                System.arraycopy(prefix, 0, bytes, 0, copyLen)
            }
            fuzzOnce(bytes)
        }
    }
}
