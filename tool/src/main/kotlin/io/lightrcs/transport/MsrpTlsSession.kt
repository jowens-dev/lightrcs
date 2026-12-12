package io.lightrcs.transport

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket

/**
 * Ephemeral RFC 4975 MSRP/TLS session over Android Conscrypt / JSSE TLS 1.3 [SSLSocket].
 *
 * Features:
 * - Chunks payloads larger than `2 KiB` cleanly via [MsrpCodec.chunkPayload].
 * - Enforces `10_000 ms` connect and read timeouts with immediate cancellation teardown.
 * - Supports `30_000 ms` post-pause idle teardown for battery hygiene.
 * - Supports both direct TLS (`DOCKER_LAB`) and Deliverable B's IMS-PDN loopback tunnel proxy.
 */
open class MsrpTlsSession(
    private val tlsConfig: TlsConfig = TlsConfig(),
    private val idleTeardownMs: Long = DEFAULT_IDLE_TEARDOWN_MS,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    companion object {
        const val DEFAULT_IDLE_TEARDOWN_MS: Long = 30_000L
        const val DEFAULT_CHUNK_SIZE: Int = MsrpCodec.DEFAULT_CHUNK_SIZE
        private const val MAX_RX_BUFFER_BYTES: Int =
            MsrpCodec.MAX_HEADER_SECTION_BYTES + MsrpCodec.MAX_CHUNK_BODY_BYTES + 1_024
    }

    private val tlsBundle: TlsContextBundle by lazy { TlsSocketFactory.buildContext(tlsConfig) }
    private val sessionMutex = Mutex()
    private val reassembler = MsrpChunkReassembler()

    @Volatile
    private var socket: SSLSocket? = null
    private var connectedHost: String? = null
    private var connectedPort: Int = -1
    private var idleTeardownJob: Job? = null

    open val isConnected: Boolean
        get() = socket?.let { it.isConnected && !it.isClosed } == true

    open suspend fun connect(
        host: String,
        port: Int,
        sniHost: String = host,
    ): Result<Unit> = sessionMutex.withLock {
        if (isConnected && connectedHost == host && connectedPort == port) {
            return@withLock Result.success(Unit)
        }
        closeInternal()
        withContext(Dispatchers.IO) {
            runCatching {
                val sock = openCancellableTlsSocket(host, port, sniHost)
                socket = sock
                connectedHost = host
                connectedPort = port
                Unit
            }
        }
    }

    /**
     * Connects to Deliverable B's `com.lightos` authenticated loopback IMS-PDN proxy on
     * `127.0.0.1:loopbackPort`, writes the one-time 32-byte bearer token prefix, and upgrades
     * the connection to end-to-end TLS 1.3 verified against [remoteHost].
     */
    suspend fun connectViaLoopbackTunnel(
        loopbackPort: Int,
        remoteHost: String,
        remotePort: Int,
        sessionBearerHex: String,
    ): Result<Unit> = sessionMutex.withLock {
        closeInternal()
        withContext(Dispatchers.IO) {
            runCatching {
                val bearerBytes = decodeHexStrict(sessionBearerHex)
                require(bearerBytes.size == 32) { "Expected 32-byte loopback bearer token" }
                val rawSocket = Socket()
                val cancelHandle = currentCoroutineContext().job.invokeOnCompletion { cause ->
                    if (cause is CancellationException) runCatching { rawSocket.close() }
                }
                try {
                    rawSocket.soTimeout = tlsConfig.readTimeoutMs
                    rawSocket.connect(InetSocketAddress("127.0.0.1", loopbackPort), tlsConfig.connectTimeoutMs)
                    rawSocket.outputStream.write(bearerBytes)
                    rawSocket.outputStream.flush()
                    val tlsSock = TlsSocketFactory.wrapExistingSocket(
                        underlying = rawSocket,
                        host = remoteHost,
                        port = remotePort,
                        bundle = tlsBundle,
                        readTimeoutMs = tlsConfig.readTimeoutMs,
                        sniHost = remoteHost,
                    )
                    socket = tlsSock
                    connectedHost = remoteHost
                    connectedPort = remotePort
                } catch (t: Throwable) {
                    runCatching { rawSocket.close() }
                    throw t
                } finally {
                    cancelHandle.dispose()
                }
            }
        }
    }

    /**
     * Sends [payload] over MSRP/TLS, automatically chunking payloads `> 2 KiB` and verifying
     * `200 OK` transaction acknowledgements for every chunk.
     *
     * By default ([closeAfterSend] = `true`), immediately closes the ephemeral outbound MSRP
     * socket once `200 OK` is received so the Focus never attempts to live-relay inbound
     * messages into an unread client socket. Never emits `X-LightRCS-Live-Reader`.
     */
    open suspend fun sendMessage(
        toPath: String,
        fromPath: String,
        messageId: String,
        contentType: String,
        payload: ByteArray,
        chunkSize: Int = DEFAULT_CHUNK_SIZE,
        extraHeaders: Map<String, String> = emptyMap(),
        closeAfterSend: Boolean = true,
    ): Result<Unit> = sessionMutex.withLock {
        val active = socket ?: return@withLock Result.failure(IOException("MSRP/TLS session is not connected"))
        val filteredHeaders = extraHeaders.filterKeys { !it.equals("X-LightRCS-Live-Reader", ignoreCase = true) }
        val chunks = MsrpCodec.chunkPayload(
            messageId = messageId,
            toPath = toPath,
            fromPath = fromPath,
            contentType = contentType,
            payload = payload,
            chunkSize = chunkSize,
            extraHeaders = filteredHeaders,
        )
        withContext(Dispatchers.IO) {
            val cancelHandle = currentCoroutineContext().job.invokeOnCompletion { cause ->
                if (cause is CancellationException) runCatching { active.close() }
            }
            try {
                val out = active.outputStream
                val input = active.inputStream
                for (chunk in chunks) {
                    val wireBytes = MsrpCodec.serialize(chunk)
                    out.write(wireBytes)
                    out.flush()

                    val response = readExpectedResponse(input, chunk.transactionId)
                    if (response.statusCode !in 200..299) {
                        throw IOException("MSRP chunk rejected: ${response.statusCode} ${response.comment}")
                    }
                }
                Result.success(Unit)
            } catch (t: Throwable) {
                closeInternal()
                Result.failure(t)
            } finally {
                cancelHandle.dispose()
                if (closeAfterSend) {
                    closeInternal()
                }
            }
        }
    }

    /**
     * Reads incoming MSRP `SEND` chunks on the active session, sends `200 OK` acknowledgements,
     * and invokes [onCompleteMessage] whenever [MsrpChunkReassembler] completes a message.
     */
    suspend fun receiveNextMessage(
        onCompleteMessage: suspend (MsrpReassemblyResult.Completed) -> Unit,
    ): Result<Boolean> = sessionMutex.withLock {
        val active = socket ?: return@withLock Result.failure(IOException("MSRP/TLS session is not connected"))
        withContext(Dispatchers.IO) {
            val cancelHandle = currentCoroutineContext().job.invokeOnCompletion { cause ->
                if (cause is CancellationException) runCatching { active.close() }
            }
            val readBuf = ByteArray(8_192)
            var buffer = ByteArray(16_384)
            var len = 0
            try {
                val input = active.inputStream
                val out = active.outputStream
                while (currentCoroutineContext().isActive) {
                    val n = try {
                        input.read(readBuf)
                    } catch (_: SocketTimeoutException) {
                        return@withContext Result.success(false)
                    }
                    if (n < 0) {
                        closeInternal()
                        return@withContext Result.success(false)
                    }
                    if (len + n > MAX_RX_BUFFER_BYTES) {
                        throw IOException("MSRP receive buffer overflow")
                    }
                    if (len + n > buffer.size) {
                        buffer = buffer.copyOf(minOf(MAX_RX_BUFFER_BYTES, maxOf(buffer.size * 2, len + n)))
                    }
                    System.arraycopy(readBuf, 0, buffer, len, n)
                    len += n

                    var offset = 0
                    while (offset < len) {
                        when (val parsed = MsrpCodec.parse(buffer, offset, len - offset)) {
                            is MsrpParseResult.Ok -> {
                                offset += parsed.bytesConsumed
                                val frame = parsed.frame
                                if (frame is MsrpRequest && frame.method.equals("SEND", ignoreCase = true)) {
                                    when (val outcome = reassembler.accept(frame)) {
                                        is MsrpReassemblyResult.Completed -> {
                                            out.write(MsrpCodec.serialize(MsrpCodec.buildResponseFor(frame, 200, "OK")))
                                            out.flush()
                                            onCompleteMessage(outcome)
                                            return@withContext Result.success(true)
                                        }
                                        is MsrpReassemblyResult.InProgress -> {
                                            out.write(MsrpCodec.serialize(MsrpCodec.buildResponseFor(frame, 200, "OK")))
                                            out.flush()
                                        }
                                        is MsrpReassemblyResult.Aborted -> {
                                            out.write(MsrpCodec.serialize(MsrpCodec.buildResponseFor(frame, 200, "OK")))
                                            out.flush()
                                        }
                                        is MsrpReassemblyResult.Rejected -> {
                                            out.write(MsrpCodec.serialize(MsrpCodec.buildResponseFor(frame, 400, "Bad Request")))
                                            out.flush()
                                        }
                                    }
                                }
                            }
                            is MsrpParseResult.Incomplete -> break
                            is MsrpParseResult.Malformed -> throw IOException("Malformed MSRP frame: ${parsed.reason}")
                        }
                    }
                    if (offset > 0) {
                        val rem = len - offset
                        if (rem > 0) System.arraycopy(buffer, offset, buffer, 0, rem)
                        len = rem
                    }
                }
                Result.success(false)
            } catch (t: Throwable) {
                closeInternal()
                Result.failure(t)
            } finally {
                cancelHandle.dispose()
            }
        }
    }

    fun onAppPause() {
        idleTeardownJob?.cancel()
        idleTeardownJob = scope.launch {
            delay(idleTeardownMs)
            close()
        }
    }

    fun onAppResume() {
        idleTeardownJob?.cancel()
        idleTeardownJob = null
    }

    open suspend fun close() = sessionMutex.withLock {
        idleTeardownJob?.cancel()
        idleTeardownJob = null
        closeInternal()
    }

    private fun closeInternal() {
        val active = socket
        socket = null
        connectedHost = null
        connectedPort = -1
        reassembler.clear()
        runCatching { active?.close() }
    }

    private suspend fun openCancellableTlsSocket(
        host: String,
        port: Int,
        sniHost: String,
    ): SSLSocket {
        val sock = tlsBundle.sslSocketFactory.createSocket() as SSLSocket
        val cancelHandle = currentCoroutineContext().job.invokeOnCompletion { cause ->
            if (cause is CancellationException) runCatching { sock.close() }
        }
        return try {
            sock.soTimeout = tlsConfig.readTimeoutMs
            sock.enabledProtocols = tlsBundle.enabledProtocols
            val params = sock.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            if (TlsSocketFactory.isValidSniHostname(sniHost)) {
                params.serverNames = listOf(SNIHostName(sniHost))
            }
            sock.sslParameters = params
            sock.connect(InetSocketAddress(host, port), tlsConfig.connectTimeoutMs)
            sock.startHandshake()
            sock
        } catch (t: Throwable) {
            runCatching { sock.close() }
            throw t
        } finally {
            cancelHandle.dispose()
        }
    }

    private fun readExpectedResponse(input: InputStream, expectedTxId: String): MsrpResponse {
        val readBuf = ByteArray(4_096)
        var buffer = ByteArray(4_096)
        var len = 0
        while (true) {
            val n = input.read(readBuf)
            if (n < 0) throw IOException("MSRP/TLS stream closed before response for tx=$expectedTxId")
            if (len + n > MAX_RX_BUFFER_BYTES) throw IOException("MSRP response exceeds buffer cap")
            if (len + n > buffer.size) {
                buffer = buffer.copyOf(minOf(MAX_RX_BUFFER_BYTES, maxOf(buffer.size * 2, len + n)))
            }
            System.arraycopy(readBuf, 0, buffer, len, n)
            len += n

            var offset = 0
            while (offset < len) {
                when (val parsed = MsrpCodec.parse(buffer, offset, len - offset)) {
                    is MsrpParseResult.Ok -> {
                        offset += parsed.bytesConsumed
                        val frame = parsed.frame
                        if (frame is MsrpResponse && frame.transactionId == expectedTxId) {
                            return frame
                        }
                    }
                    is MsrpParseResult.Incomplete -> break
                    is MsrpParseResult.Malformed -> throw IOException("Malformed MSRP response: ${parsed.reason}")
                }
            }
            if (offset > 0) {
                val rem = len - offset
                if (rem > 0) System.arraycopy(buffer, offset, buffer, 0, rem)
                len = rem
            }
        }
    }

    private fun decodeHexStrict(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Hex string must have even length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
