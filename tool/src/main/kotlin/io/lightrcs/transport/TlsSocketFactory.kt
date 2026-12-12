package io.lightrcs.transport

import io.lightrcs.data.ConfigImporter
import io.lightrcs.provisioning.ProvisioningMode
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class TlsConfig(
    val mode: ProvisioningMode = ProvisioningMode.DOCKER_LAB,
    val labCaPem: String? = null,
    val allowTls12Fallback: Boolean = false,
    val connectTimeoutMs: Int = DEFAULT_TIMEOUT_MS,
    val readTimeoutMs: Int = DEFAULT_TIMEOUT_MS,
) {
    companion object {
        const val DEFAULT_TIMEOUT_MS: Int = 10_000
    }
}

class TlsContextBundle(
    val sslContext: SSLContext,
    val sslSocketFactory: SSLSocketFactory,
    val trustManager: X509TrustManager,
    val enabledProtocols: Array<String>,
)

/**
 * Shared Conscrypt/JSSE TLS 1.3 factory for SIP/TLS, MSRP/TLS, ACS, HTTP-FT, and Push Registration.
 *
 * Security invariants:
 * - Enforces TLS 1.3 (optional TLS 1.2 fallback ONLY when explicitly requested).
 * - Always enables RFC 6125 hostname verification (`endpointIdentificationAlgorithm = "HTTPS"`).
 * - Always attaches explicit SNI ([SNIHostName]) for DNS hostnames.
 * - Trusts [TlsConfig.labCaPem] EXCLUSIVELY when `mode == ProvisioningMode.DOCKER_LAB`.
 *   Production [ProvisioningMode.LIGHTOS_CARRIER_IMS] always uses the Android system trust store.
 */
object TlsSocketFactory {
    const val DEFAULT_CONNECT_TIMEOUT_MS: Int = 10_000
    const val DEFAULT_READ_TIMEOUT_MS: Int = 10_000

    private val IPV4_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val DNS_HOSTNAME_REGEX = Regex("""^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$""")

    fun buildContext(config: TlsConfig): TlsContextBundle {
        val trustManager = buildTrustManager(config.mode, config.labCaPem)
        val sslContext = SSLContext.getInstance("TLSv1.3")
        sslContext.init(null, arrayOf<TrustManager>(trustManager), SecureRandom())
        val enabledProtocols = if (config.allowTls12Fallback) {
            arrayOf("TLSv1.3", "TLSv1.2")
        } else {
            arrayOf("TLSv1.3")
        }
        return TlsContextBundle(
            sslContext = sslContext,
            sslSocketFactory = sslContext.socketFactory,
            trustManager = trustManager,
            enabledProtocols = enabledProtocols,
        )
    }

    fun buildTrustManager(mode: ProvisioningMode, labCaPem: String?): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        if (mode == ProvisioningMode.DOCKER_LAB && !labCaPem.isNullOrBlank()) {
            val certs = ConfigImporter.validatePemCertificates(labCaPem)
            val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                certs.forEachIndexed { index, cert ->
                    setCertificateEntry("lab-ca-$index", cert)
                }
            }
            tmf.init(keyStore)
        } else {
            // Production carrier mode (or no lab CA provided): trust ONLY the system CA store.
            tmf.init(null as KeyStore?)
        }
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: error("No X509TrustManager available from TrustManagerFactory")
    }

    fun openTlsSocket(
        host: String,
        port: Int,
        bundle: TlsContextBundle,
        connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
        readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
        sniHost: String = host,
    ): SSLSocket {
        require(port in 1..65535) { "Invalid port: $port" }
        val socket = bundle.sslSocketFactory.createSocket() as SSLSocket
        try {
            configureTlsParameters(socket, bundle, readTimeoutMs, sniHost)
            socket.connect(InetSocketAddress(host, port), connectTimeoutMs)
            socket.startHandshake()
            return socket
        } catch (t: Throwable) {
            runCatching { socket.close() }
            throw t
        }
    }

    /**
     * Wraps an already-connected TCP [underlying] socket in TLS 1.3 (used e.g. for Deliverable B's
     * IMS-PDN loopback MSRP tunnel after the bearer prefix handshake, verifying against [sniHost]).
     */
    fun wrapExistingSocket(
        underlying: Socket,
        host: String,
        port: Int,
        bundle: TlsContextBundle,
        readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
        sniHost: String = host,
    ): SSLSocket {
        val sslSocket = bundle.sslSocketFactory.createSocket(underlying, sniHost, port, true) as SSLSocket
        try {
            configureTlsParameters(sslSocket, bundle, readTimeoutMs, sniHost)
            sslSocket.startHandshake()
            return sslSocket
        } catch (t: Throwable) {
            runCatching { sslSocket.close() }
            throw t
        }
    }

    fun buildOkHttpClient(config: TlsConfig): OkHttpClient {
        val bundle = buildContext(config)
        val tlsVersions = if (config.allowTls12Fallback) {
            arrayOf(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
        } else {
            arrayOf(TlsVersion.TLS_1_3)
        }
        val spec = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
            .tlsVersions(*tlsVersions)
            .build()

        return OkHttpClient.Builder()
            .sslSocketFactory(bundle.sslSocketFactory, bundle.trustManager)
            .connectionSpecs(listOf(spec))
            .connectTimeout(config.connectTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .readTimeout(config.readTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .writeTimeout(config.readTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }

    internal fun isValidSniHostname(host: String): Boolean {
        val candidate = host.trim()
        if (candidate.isEmpty() || candidate.length > 253) return false
        if (candidate.contains(':') || IPV4_REGEX.matches(candidate)) return false
        return DNS_HOSTNAME_REGEX.matches(candidate)
    }

    private fun configureTlsParameters(
        socket: SSLSocket,
        bundle: TlsContextBundle,
        readTimeoutMs: Int,
        sniHost: String,
    ) {
        socket.soTimeout = readTimeoutMs
        socket.enabledProtocols = bundle.enabledProtocols
        val params: SSLParameters = socket.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        if (isValidSniHostname(sniHost)) {
            params.serverNames = listOf(SNIHostName(sniHost))
        }
        socket.sslParameters = params
    }
}
