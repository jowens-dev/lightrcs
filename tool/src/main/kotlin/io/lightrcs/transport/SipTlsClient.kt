package io.lightrcs.transport

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.CompletableDeferred
import java.io.IOException
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket

/**
 * Pure-Kotlin RFC 3261 SIP/TLS client over Android Conscrypt / JSSE TLS 1.3 [SSLSocket].
 *
 * Concurrency & battery invariants:
 * - Retains a single [TlsContextBundle] (`SSLContext` + `clientSessionContext`) for TLS 1.3 session reuse.
 * - Enforces `10_000 ms` connect and read timeouts (`soTimeout`).
 * - Cancels blocking socket I/O cleanly via coroutine cancellation (`invokeOnCompletion { socket.close() }`).
 * - Automatically tears down idle sockets `30_000 ms` after [onAppPause] to preserve Light Flip's 1,800 mAh battery.
 */
open class SipTlsClient(
    private val tlsConfig: TlsConfig = TlsConfig(),
    private val idleTeardownMs: Long = DEFAULT_IDLE_TEARDOWN_MS,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    companion object {
        const val DEFAULT_TIMEOUT_MS: Long = 10_000L
        const val DEFAULT_IDLE_TEARDOWN_MS: Long = 30_000L
        private const val MAX_READ_BUFFER_BYTES: Int =
            SipCodec.MAX_HEADER_SECTION_BYTES + SipCodec.MAX_BODY_BYTES + 4_096
    }

    private val tlsBundle: TlsContextBundle by lazy { TlsSocketFactory.buildContext(tlsConfig) }
    private val lifecycleMutex = Mutex()
    private val writeMutex = Mutex()

    @Volatile
    private var socket: SSLSocket? = null
    private var readerJob: Job? = null
    private var idleTeardownJob: Job? = null

    private val pendingTransactions = ConcurrentHashMap<String, CompletableDeferred<SipResponse>>()
    private val _incomingRequests = MutableSharedFlow<SipRequest>(extraBufferCapacity = 64)
    val incomingRequests: Flow<SipRequest> = _incomingRequests.asSharedFlow()

    open val isConnected: Boolean
        get() = socket?.let { it.isConnected && !it.isClosed } == true

    open val localHostAddress: String
        get() = socket?.localAddress?.hostAddress ?: "127.0.0.1"

    open val localPort: Int
        get() = socket?.localPort?.takeIf { it > 0 } ?: 5061

    open suspend fun connect(
        host: String,
        port: Int,
        sniHost: String = host,
    ): Result<Unit> = lifecycleMutex.withLock {
        if (isConnected) return@withLock Result.success(Unit)
        closeInternal()
        withContext(Dispatchers.IO) {
            runCatching {
                val newSocket = openCancellableTlsSocket(host, port, sniHost)
                socket = newSocket
                readerJob = scope.launch(Dispatchers.IO) {
                    runReaderLoop(newSocket)
                }
                Unit
            }
        }
    }

    suspend fun sendRequest(
        request: SipRequest,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
    ): SipResponse {
        val txKey = transactionKey(request.callId, request.cseq)
            ?: throw IOException("SIP request missing Call-ID or CSeq header")
        val deferred = CompletableDeferred<SipResponse>()
        pendingTransactions[txKey] = deferred
        try {
            writeMessage(request)
            return withTimeout(timeoutMs) {
                deferred.await()
            }
        } finally {
            pendingTransactions.remove(txKey, deferred)
        }
    }

    /**
     * Sends a SIP request and transparently performs a single RFC 2617/7616 Digest auth retry
     * if the server challenges with `401 Unauthorized` or `407 Proxy Authentication Required`.
     */
    open suspend fun sendRequestWithAuth(
        initialCSeq: Int,
        username: String,
        password: String?,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        buildRequest: (cseq: Int, authHeader: SipHeader?) -> SipRequest,
    ): SipResponse {
        val firstReq = buildRequest(initialCSeq, null)
        val firstResp = sendRequest(firstReq, timeoutMs)
        if ((firstResp.statusCode != 401 && firstResp.statusCode != 407) || password.isNullOrEmpty()) {
            return firstResp
        }

        val isProxyAuth = firstResp.statusCode == 407
        val challengeHeader = if (isProxyAuth) {
            firstResp.header("Proxy-Authenticate")
        } else {
            firstResp.header("WWW-Authenticate")
        } ?: return firstResp

        val challenge = SipCodec.parseDigestChallenge(challengeHeader) ?: return firstResp
        val authValue = SipCodec.buildDigestAuthorization(
            challenge = challenge,
            username = username,
            password = password,
            method = firstReq.method,
            uri = firstReq.requestUri,
            entityBody = firstReq.body,
        )
        val authHeaderName = if (isProxyAuth) "Proxy-Authorization" else "Authorization"
        val retryReq = buildRequest(initialCSeq + 1, SipHeader(authHeaderName, authValue))
        return sendRequest(retryReq, timeoutMs)
    }

    suspend fun sendResponse(response: SipResponse) {
        writeMessage(response)
    }

    /**
     * Schedules an idle socket teardown after [idleTeardownMs] (`30 s` default) when the UI
     * pauses so Light Flip never holds a persistent foreground SIP socket in the background.
     */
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

    open suspend fun close() = lifecycleMutex.withLock {
        idleTeardownJob?.cancel()
        idleTeardownJob = null
        closeInternal()
    }

    private fun closeInternal() {
        readerJob?.cancel()
        readerJob = null
        val active = socket
        socket = null
        runCatching { active?.close() }
        val failure = IOException("SIP/TLS connection closed")
        pendingTransactions.forEach { (key, deferred) ->
            if (pendingTransactions.remove(key, deferred)) {
                deferred.completeExceptionally(failure)
            }
        }
    }

    private suspend fun writeMessage(message: SipMessage) {
        val bytes = SipCodec.serialize(message)
        writeMutex.withLock {
            val active = socket ?: throw IOException("SIP/TLS socket is not connected")
            withContext(Dispatchers.IO) {
                val cancelHandle = currentCoroutineContext().job.invokeOnCompletion { cause ->
                    if (cause is CancellationException) {
                        runCatching { active.close() }
                    }
                }
                try {
                    val out = active.outputStream
                    out.write(bytes)
                    out.flush()
                } finally {
                    cancelHandle.dispose()
                }
            }
        }
    }

    private suspend fun openCancellableTlsSocket(
        host: String,
        port: Int,
        sniHost: String,
    ): SSLSocket {
        val sock = tlsBundle.sslSocketFactory.createSocket() as SSLSocket
        val cancelHandle = currentCoroutineContext().job.invokeOnCompletion { cause ->
            if (cause is CancellationException) {
                runCatching { sock.close() }
            }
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

    private suspend fun runReaderLoop(activeSocket: SSLSocket) {
        val cancelHandle = currentCoroutineContext().job.invokeOnCompletion {
            runCatching { activeSocket.close() }
        }
        val readChunk = ByteArray(8_192)
        var buffer = ByteArray(16_384)
        var bufferedLen = 0
        try {
            val input = activeSocket.inputStream
            while (currentCoroutineContext().isActive && !activeSocket.isClosed) {
                val bytesRead = try {
                    input.read(readChunk)
                } catch (_: SocketTimeoutException) {
                    continue
                }
                if (bytesRead < 0) break
                if (bytesRead == 0) continue

                if (bufferedLen + bytesRead > MAX_READ_BUFFER_BYTES) {
                    break
                }
                if (bufferedLen + bytesRead > buffer.size) {
                    val nextCap = minOf(MAX_READ_BUFFER_BYTES, maxOf(buffer.size * 2, bufferedLen + bytesRead))
                    buffer = buffer.copyOf(nextCap)
                }
                System.arraycopy(readChunk, 0, buffer, bufferedLen, bytesRead)
                bufferedLen += bytesRead

                var consumedTotal = 0
                while (consumedTotal < bufferedLen) {
                    when (val parsed = SipCodec.parse(buffer, consumedTotal, bufferedLen - consumedTotal)) {
                        is SipParseResult.Ok -> {
                            consumedTotal += parsed.bytesConsumed
                            dispatchIncomingMessage(parsed.message)
                        }
                        is SipParseResult.Incomplete -> break
                        is SipParseResult.Malformed -> {
                            // Stream desynchronized on TLS socket; close cleanly so caller can reconnect.
                            return
                        }
                    }
                }

                if (consumedTotal > 0) {
                    val remaining = bufferedLen - consumedTotal
                    if (remaining > 0) {
                        System.arraycopy(buffer, consumedTotal, buffer, 0, remaining)
                    }
                    bufferedLen = remaining
                }
            }
        } catch (_: IOException) {
            // Normal close or network reset
        } finally {
            cancelHandle.dispose()
            runCatching { activeSocket.close() }
            if (socket === activeSocket) {
                socket = null
            }
            val closedErr = IOException("SIP/TLS stream terminated")
            pendingTransactions.forEach { (key, deferred) ->
                if (pendingTransactions.remove(key, deferred)) {
                    deferred.completeExceptionally(closedErr)
                }
            }
        }
    }

    private fun dispatchIncomingMessage(message: SipMessage) {
        when (message) {
            is SipResponse -> {
                // Ignore provisional 1xx responses while waiting for the final transaction response.
                if (message.statusCode in 100..199) return
                val txKey = transactionKey(message.callId, message.cseq) ?: return
                pendingTransactions.remove(txKey)?.complete(message)
            }
            is SipRequest -> {
                _incomingRequests.tryEmit(message)
            }
        }
    }

    private fun transactionKey(callId: String?, cseq: String?): String? {
        val cleanCallId = callId?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val num = SipCodec.extractCSeqNumber(cseq) ?: return null
        val method = SipCodec.extractCSeqMethod(cseq)?.uppercase() ?: return null
        return "$cleanCallId|$num|$method"
    }
}
