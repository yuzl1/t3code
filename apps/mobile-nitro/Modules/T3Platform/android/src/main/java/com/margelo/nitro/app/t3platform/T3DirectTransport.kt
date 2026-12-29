package com.margelo.nitro.app.t3platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import com.margelo.nitro.renderer.AndroidHost
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import okhttp3.ConnectionSpec
import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.TlsVersion
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.json.JSONObject

internal data class T3DirectRoute(
  val hostKeyFingerprint: String = "",
  val tlsTrust: String = "",
  val transport: String = "",
  val serviceName: String = "",
  val serviceType: String = "",
  val serviceDomain: String = "",
  val serviceInterface: String = "",
  val connectAddress: String = "",
) {
  val requiresRouteAwareTransport: Boolean
    get() =
      hostKeyFingerprint.isNotEmpty() ||
        tlsTrust.isNotEmpty() ||
        transport.isNotEmpty() ||
        serviceName.isNotEmpty() ||
        serviceType.isNotEmpty() ||
        serviceDomain.isNotEmpty() ||
        serviceInterface.isNotEmpty() ||
        connectAddress.isNotEmpty()

  val pinsHost: Boolean
    get() = tlsTrust == "pinned-host"

  companion object {
    fun parse(json: String): T3DirectRoute {
      if (json.isEmpty()) return T3DirectRoute()
      val objectValue = JSONObject(json)
      fun value(key: String): String = objectValue.optString(key, "")
      return T3DirectRoute(
        hostKeyFingerprint = value("hostKeyFingerprint"),
        tlsTrust = value("tlsTrust"),
        transport = value("transport"),
        serviceName = value("serviceName"),
        serviceType = value("serviceType"),
        serviceDomain = value("serviceDomain"),
        serviceInterface = value("serviceInterface"),
        connectAddress = value("connectAddress"),
      )
    }
  }
}

internal data class T3ScannedDirectService(
  val name: String,
  val serviceType: String,
  val serviceDomain: String,
  val serviceInterface: String,
  val connectAddress: String,
  val host: String,
  val port: Int,
  val txt: Map<String, String>,
  val transport: String,
)

internal interface T3DirectWebSocketListener {
  fun onOpen()
  fun onText(text: String)
  fun onBinary(data: ByteArray)
  fun onFailure(message: String)
  fun onClosed(code: Int, reason: String)
}

internal class T3DirectWebSocket(
  url: String,
  headers: Map<String, String>,
  private val route: T3DirectRoute,
  private val listener: T3DirectWebSocketListener,
) {
  private data class PendingOutbound(
    val text: String? = null,
    val bytes: ByteArray? = null,
    val byteCount: Int,
  )

  private val request: Request
  private val clients: List<OkHttpClient>
  private val lock = Any()
  private val pendingOutbound = ArrayDeque<PendingOutbound>()
  private var pendingOutboundBytes = 0
  private var active: WebSocket? = null
  private var nextClient = 0
  private var opened = false
  private var closed = false
  private var lastFailure: String? = null

  init {
    if (route.transport == "awdl") {
      throw UnsupportedOperationException(
        "AWDL peer-to-peer links are only available on Apple devices.",
      )
    }
    val secureUrl = directHttpsUrl(url, webSocket = true)
    val builder = Request.Builder().url(secureUrl)
    for ((name, value) in headers) {
      builder.header(name, value)
    }
    request = builder.build()
    clients = T3DirectTransport.clientsFor(route)
  }

  fun start() {
    synchronized(lock) {
      if (closed || nextClient > 0) return
    }
    connectNext()
  }

  fun sendText(text: String): Boolean =
    send(PendingOutbound(text = text, byteCount = text.toByteArray(Charsets.UTF_8).size))

  fun sendBinary(bytes: ByteArray): Boolean =
    send(PendingOutbound(bytes = bytes.copyOf(), byteCount = bytes.size))

  fun close() {
    val socket = synchronized(lock) {
      closed = true
      pendingOutbound.clear()
      pendingOutboundBytes = 0
      active.also { active = null }
    }
    socket?.close(1000, null)
  }

  private fun send(message: PendingOutbound): Boolean {
    val socket: WebSocket
    synchronized(lock) {
      if (closed) return false
      if (!opened) {
        if (pendingOutbound.size >= MAX_PENDING_OUTBOUND_MESSAGES ||
          pendingOutboundBytes + message.byteCount > MAX_PENDING_OUTBOUND_BYTES
        ) {
          return false
        }
        pendingOutbound.addLast(message)
        pendingOutboundBytes += message.byteCount
        return true
      }
      socket = active ?: return false
    }
    return sendOn(socket, message)
  }

  private fun sendOn(socket: WebSocket, message: PendingOutbound): Boolean =
    if (message.text != null) socket.send(message.text)
    else socket.send(message.bytes!!.toByteString())

  private fun connectNext() {
    val client: OkHttpClient?
    val attempt: Int
    synchronized(lock) {
      if (closed) return
      client = clients.getOrNull(nextClient)
      attempt = nextClient
      nextClient += 1
    }
    if (client == null) {
      listener.onFailure(lastFailure ?: "Unable to reach the direct WebSocket endpoint.")
      return
    }
    val websocket = client.newWebSocket(
      request,
      object : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) {
          val accepted: Boolean
          var flushFailed = false
          synchronized(lock) {
            if (closed) {
              accepted = false
            } else {
              opened = true
              active = webSocket
              accepted = true
              while (pendingOutbound.isNotEmpty()) {
                val message = pendingOutbound.removeFirst()
                pendingOutboundBytes -= message.byteCount
                if (!sendOn(webSocket, message)) {
                  flushFailed = true
                  pendingOutbound.clear()
                  pendingOutboundBytes = 0
                  break
                }
              }
            }
          }
          if (!accepted) {
            webSocket.cancel()
            return
          }
          if (flushFailed) {
            webSocket.cancel()
            listener.onFailure("WebSocket send buffer is full.")
          } else {
            listener.onOpen()
          }
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
          if (!isClosed()) listener.onText(text)
        }

        override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
          if (!isClosed()) listener.onBinary(bytes.toByteArray())
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
          webSocket.close(1000, null)
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
          synchronized(lock) {
            if (active === webSocket) active = null
            pendingOutbound.clear()
            pendingOutboundBytes = 0
          }
          if (!isClosed()) listener.onClosed(code, reason)
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
          val message = t.message ?: response?.message ?: t.javaClass.simpleName
          val retry: Boolean
          synchronized(lock) {
            if (active === webSocket) active = null
            pendingOutbound.clear()
            pendingOutboundBytes = 0
            lastFailure = message
            retry = !closed && !opened && nextClient < clients.size
          }
          when {
            retry -> connectNext()
            isClosed() -> Unit
            attempt >= 0 -> listener.onFailure(message)
          }
        }
      },
    )
    synchronized(lock) {
      if (closed) websocket.cancel() else active = websocket
    }
  }

  private fun isClosed(): Boolean = synchronized(lock) { closed }

  private companion object {
    const val MAX_PENDING_OUTBOUND_MESSAGES = 128
    const val MAX_PENDING_OUTBOUND_BYTES = 2 * 1024 * 1024
  }
}

internal object T3DirectTransport {
  private const val P256_SPKI_PREFIX_HEX =
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
  private val sslContext = SSLContext.getInstance("TLS")
  private val defaultTrustManager: X509TrustManager

  init {
    val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    factory.init(null as KeyStore?)
    defaultTrustManager = factory.trustManagers
      .filterIsInstance<X509TrustManager>()
      .first()
    sslContext.init(null, arrayOf(defaultTrustManager), SecureRandom())
  }

  private val tls13Spec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
    .tlsVersions(TlsVersion.TLS_1_3)
    .build()

  fun scan(): List<T3ScannedDirectService> {
    val context = AndroidHost.context.applicationContext
    val nsd = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
      ?: return emptyList()
    val main = Handler(Looper.getMainLooper())
    val found = LinkedHashMap<String, NsdServiceInfo>()
    val finish = CountDownLatch(1)
    val discoveryListener = object : NsdManager.DiscoveryListener {
      override fun onDiscoveryStarted(regType: String) {}

      override fun onServiceFound(service: NsdServiceInfo) {
        val key = "${service.serviceName}|${service.serviceType}"
        synchronized(found) { found[key] = service }
      }

      override fun onServiceLost(service: NsdServiceInfo) {
        val key = "${service.serviceName}|${service.serviceType}"
        synchronized(found) { found.remove(key) }
      }

      override fun onDiscoveryStopped(serviceType: String) {}

      override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
        finish.countDown()
      }

      override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
        finish.countDown()
      }
    }
    main.post {
      try {
        nsd.discoverServices("_t3code._tcp", NsdManager.PROTOCOL_DNS_SD, discoveryListener)
      } catch (_: Throwable) {
        finish.countDown()
      }
    }
    finish.await(1_800, TimeUnit.MILLISECONDS)
    main.post { runCatching { nsd.stopServiceDiscovery(discoveryListener) } }

    val services = synchronized(found) { found.values.toList() }
    val resolved = mutableListOf<T3ScannedDirectService>()
    for (service in services) {
      val info = resolveService(nsd, main, service) ?: continue
      val host = extractHost(info) ?: continue
      val port = info.port
      if (port !in 1..65_535) continue
      val txt = extractTxt(info)
      val serviceInterface = serviceInterfaceFor(context, info)
      resolved += T3ScannedDirectService(
        name = info.serviceName,
        serviceType = info.serviceType,
        serviceDomain = "local.",
        serviceInterface = serviceInterface,
        connectAddress = host,
        host = host,
        port = port,
        txt = txt,
        transport = detectTransport(context, host, serviceInterface),
      )
    }
    return resolved.sortedWith(compareBy({ it.name }, { it.host }))
  }

  fun sendHttp(
    route: T3DirectRoute,
    method: String,
    url: String,
    headers: Map<String, String>,
    body: ByteArray,
  ): T3DirectHttpResult {
    if (route.transport == "awdl") {
      throw UnsupportedOperationException(
        "AWDL peer-to-peer links are only available on Apple devices.",
      )
    }
    val secureUrl = directHttpsUrl(url, webSocket = false).toHttpUrlOrNull()
      ?: throw IllegalArgumentException("Invalid direct HTTP URL: $url")
    val upperMethod = method.uppercase()
    if (upperMethod.isEmpty() || upperMethod.any { it !in 'A'..'Z' }) {
      throw IllegalArgumentException("Invalid HTTP method: $method")
    }
    for ((name, value) in headers) {
      if (name.isEmpty() || name.contains('\r') || name.contains('\n') ||
        value.contains('\r') || value.contains('\n')
      ) {
        throw IllegalArgumentException("Invalid HTTP header")
      }
    }
    val requiresBody = upperMethod in setOf("POST", "PUT", "PATCH", "PROPPATCH", "REPORT")
    val requestBody =
      if (body.isNotEmpty() || requiresBody) body.toRequestBody(null) else null
    val builder = Request.Builder().url(secureUrl).method(upperMethod, requestBody)
    for ((name, value) in headers) {
      builder.header(name, value)
    }
    val request = builder.build()
    var lastError: Throwable? = null
    for (client in clientsFor(route)) {
      try {
        return client.newCall(request).execute().use { response ->
          val bytes = response.body?.bytes() ?: ByteArray(0)
          T3DirectHttpResult(
            status = response.code,
            statusText = response.message,
            headers = responseHeaders(response),
            body = bytes,
            url = response.request.url.toString(),
          )
        }
      } catch (error: Throwable) {
        lastError = error
      }
    }
    throw lastError ?: IllegalStateException("Unable to reach the direct HTTP endpoint.")
  }

  fun clientsFor(route: T3DirectRoute): List<OkHttpClient> {
    if (route.transport == "awdl") {
      throw UnsupportedOperationException(
        "AWDL peer-to-peer links are only available on Apple devices.",
      )
    }
    val clients = mutableListOf<OkHttpClient>()
    for (network in candidateNetworks(route)) {
      clients += clientFor(network, route)
    }
    return clients
  }

  private fun clientFor(network: Network, route: T3DirectRoute): OkHttpClient {
    val builder = OkHttpClient.Builder()
      .connectionSpecs(listOf(tls13Spec))
      .connectTimeout(5, TimeUnit.SECONDS)
      .readTimeout(60, TimeUnit.SECONDS)
      .writeTimeout(30, TimeUnit.SECONDS)
      .retryOnConnectionFailure(false)
      .followRedirects(false)
      .followSslRedirects(false)
    builder.socketFactory(network.socketFactory)
    val connectAddress = route.connectAddress.trim()
    if (connectAddress.isNotEmpty()) {
      val address = resolveConnectAddress(connectAddress)
      builder.dns(object : Dns {
        override fun lookup(hostname: String): List<InetAddress> = listOf(address)
      })
    }
    if (route.pinsHost) {
      val expected = normalizeFingerprint(route.hostKeyFingerprint)
      val trustManager = PinnedTrustManager(expected)
      val pinnedContext = SSLContext.getInstance("TLS")
      pinnedContext.init(null, arrayOf(trustManager), SecureRandom())
      builder.sslSocketFactory(pinnedContext.socketFactory, trustManager)
      // The paired host key replaces CA and hostname validation for direct routes.
      builder.hostnameVerifier { _, _ -> true }
    }
    return builder.build()
  }

  private fun resolveConnectAddress(raw: String): InetAddress {
    val trimmed = raw.trim()
    require(trimmed.isNotEmpty() && trimmed.length <= 253) { "Invalid direct connect address" }
    require(trimmed.none { it.isWhitespace() || it in "/?#@" }) {
      "Invalid direct connect address"
    }
    var host = trimmed
    if (host.startsWith("[") && host.endsWith("]")) {
      host = host.substring(1, host.length - 1)
    }
    val percent = host.indexOf('%')
    val scopeName = if (percent >= 0) host.substring(percent + 1) else ""
    if (percent >= 0) {
      require(
        scopeName.isNotEmpty() && scopeName.length <= 64 &&
          scopeName.all { it.isLetterOrDigit() || it in "_.:-" },
      ) { "Invalid direct connect address scope" }
      host = host.substring(0, percent)
    }
    require(host.isNotEmpty()) { "Invalid direct connect address" }
    val lower = host.lowercase()
    require(
      lower != "localhost" &&
        !lower.endsWith(".localhost") &&
        lower != "::1" &&
        lower != "::" &&
        lower != "0.0.0.0" &&
        !lower.startsWith("127."),
    ) { "Invalid direct connect address" }
    val address = InetAddress.getByName(host)
    if (scopeName.isNotEmpty() && address is Inet6Address) {
      val scopeInterface = runCatching { NetworkInterface.getByName(scopeName) }.getOrNull()
      if (scopeInterface != null) {
        return Inet6Address.getByAddress(null, address.address, scopeInterface)
      }
    }
    return address
  }

  private fun candidateNetworks(route: T3DirectRoute): List<Network> {
    val context = AndroidHost.context
    val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
      ?: return emptyList()
    val networks = runCatching {
      (listOfNotNull(manager.activeNetwork) + manager.allNetworks.toList())
        .distinctBy { it.networkHandle }
    }.getOrDefault(emptyList())
    val exactInterface = route.serviceInterface.trim()
    val interfaceMatches = { network: Network ->
      exactInterface.isEmpty() ||
        manager.getLinkProperties(network)?.interfaceName == exactInterface
    }
    if (route.transport == "remote" || route.transport == "tailnet") {
      val vpn = networks.filter { network ->
        manager.getNetworkCapabilities(network)
          ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
      }
      val active = listOfNotNull(manager.activeNetwork)
      return (vpn + active).filter(interfaceMatches).distinctBy { it.networkHandle }
    }
    if (route.transport.isEmpty()) {
      val active = listOfNotNull(manager.activeNetwork)
      val vpn = networks.filter { network ->
        manager.getNetworkCapabilities(network)
          ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
      }
      return (active + vpn).filter(interfaceMatches).distinctBy { it.networkHandle }
    }
    return networks.filter { network ->
      val capabilities = manager.getNetworkCapabilities(network) ?: return@filter false
      if (!interfaceMatches(network)) return@filter false
      val interfaceName = manager.getLinkProperties(network)?.interfaceName?.lowercase().orEmpty()
      val usbInterface = isUsbInterface(interfaceName)
      when (route.transport) {
        "usb" ->
          capabilities.hasTransport(NetworkCapabilities.TRANSPORT_USB) ||
            (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) && usbInterface)
        "lan" ->
          capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) && !usbInterface)
        else -> false
      }
    }
  }

  private fun directHttpsUrl(rawUrl: String, webSocket: Boolean): String {
    val lower = rawUrl.lowercase()
    return when {
      webSocket && lower.startsWith("wss://") -> rawUrl
      webSocket && lower.startsWith("ws://") -> "wss://" + rawUrl.substring(5)
      !webSocket && lower.startsWith("https://") -> rawUrl
      !webSocket && lower.startsWith("http://") -> "https://" + rawUrl.substring(7)
      else -> throw IllegalArgumentException("Unsupported direct URL: $rawUrl")
    }
  }

  private fun responseHeaders(response: Response): Map<String, String> {
    val result = LinkedHashMap<String, String>()
    for (name in response.headers.names()) {
      val values = response.headers.values(name)
      result[name.lowercase()] = values.joinToString(", ")
    }
    return result
  }

  private fun resolveService(
    nsd: NsdManager,
    main: Handler,
    service: NsdServiceInfo,
  ): NsdServiceInfo? {
    val resolved = AtomicReference<NsdServiceInfo?>()
    val done = CountDownLatch(1)
    val listener = object : NsdManager.ResolveListener {
      override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
        done.countDown()
      }

      override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
        resolved.set(serviceInfo)
        done.countDown()
      }
    }
    main.post {
      try {
        nsd.resolveService(service, listener)
      } catch (_: Throwable) {
        done.countDown()
      }
    }
    done.await(1_500, TimeUnit.MILLISECONDS)
    return resolved.get()
  }

  private fun extractHost(info: NsdServiceInfo): String? {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      val addresses = info.hostAddresses
      val preferred =
        addresses.firstOrNull { it is Inet4Address }
          ?: addresses.firstOrNull { !it.isLinkLocalAddress }
      usableHost(preferred)?.let { return it }
      for (address in addresses) {
        usableHost(address)?.let { return it }
      }
      return null
    }
    return usableHost(info.host)
  }

  private fun usableHost(address: InetAddress?): String? {
    if (address == null || address.isAnyLocalAddress || address.isLoopbackAddress ||
      address.isMulticastAddress || address.isLinkLocalAddress
    ) {
      return null
    }
    return cleanHost(address.hostAddress)
  }

  private fun usableHost(value: String?): String? {
    val host = cleanHost(value) ?: return null
    val address = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return null
    if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isMulticastAddress ||
      address.isLinkLocalAddress
    ) {
      return null
    }
    return host
  }

  private fun cleanHost(value: String?): String? {
    var host = value?.trim().orEmpty()
    if (host.startsWith("[") && host.endsWith("]")) {
      host = host.substring(1, host.length - 1)
    }
    val zone = host.indexOf('%')
    if (zone >= 0) host = host.substring(0, zone)
    if (host.isEmpty() || host == "::" || host == "::1" || host == "0.0.0.0" ||
      host.startsWith("127.") || host.equals("localhost", ignoreCase = true)
    ) {
      return null
    }
    return host
  }

  private fun extractTxt(info: NsdServiceInfo): Map<String, String> {
    val result = LinkedHashMap<String, String>()
    runCatching {
      for ((key, value) in info.attributes) {
        result[key] = String(value, Charsets.UTF_8)
      }
    }
    return result
  }

  private fun serviceInterfaceFor(context: Context, info: NsdServiceInfo): String {
    if (Build.VERSION.SDK_INT < 34) return ""
    val network = runCatching {
      NsdServiceInfo::class.java.getMethod("getNetwork").invoke(info) as? Network
    }.getOrNull() ?: return ""
    val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
      ?: return ""
    return manager.getLinkProperties(network)?.interfaceName?.trim().orEmpty()
  }

  private fun detectTransport(context: Context, host: String, serviceInterface: String): String {
    val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
      ?: return "lan"
    if (isUsbInterface(serviceInterface)) return "usb"
    val networks = runCatching { manager.allNetworks.toList() }.getOrDefault(emptyList())
    if (serviceInterface.isNotEmpty()) {
      val network = networks.firstOrNull { candidate ->
        manager.getLinkProperties(candidate)?.interfaceName == serviceInterface
      } ?: return "lan"
      val capabilities = manager.getNetworkCapabilities(network) ?: return "lan"
      return if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_USB)) "usb" else "lan"
    }
    val address = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return "lan"
    val matching = networks.filter { network ->
      val properties = manager.getLinkProperties(network) ?: return@filter false
      properties.linkAddresses.any { link ->
        sameSubnet(link.address, address, link.prefixLength)
      }
    }
    return if (matching.any { network ->
        val capabilities = manager.getNetworkCapabilities(network)
        capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_USB) == true ||
          (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true &&
            isUsbInterface(manager.getLinkProperties(network)?.interfaceName.orEmpty()))
      }
    ) {
      "usb"
    } else {
      "lan"
    }
  }

  private fun isUsbInterface(name: String): Boolean {
    val normalized = name.lowercase()
    return normalized.contains("usb") ||
      normalized.contains("rndis") ||
      normalized.startsWith("ncm")
  }

  private fun sameSubnet(local: InetAddress, remote: InetAddress, prefixLength: Int): Boolean {
    val localBytes = local.address
    val remoteBytes = remote.address
    if (localBytes.size != remoteBytes.size) return false
    val fullBytes = prefixLength / 8
    val remainingBits = prefixLength % 8
    for (index in 0 until fullBytes) {
      if (localBytes[index] != remoteBytes[index]) return false
    }
    if (remainingBits > 0 && fullBytes < localBytes.size) {
      val mask = (0xff shl (8 - remainingBits)) and 0xff
      if ((localBytes[fullBytes].toInt() and mask) != (remoteBytes[fullBytes].toInt() and mask)) {
        return false
      }
    }
    return true
  }

  private fun normalizeFingerprint(raw: String): String {
    val value = raw.trim().lowercase()
    if (value.length != 64 || value.any { it !in "0123456789abcdef" }) {
      throw IllegalArgumentException("The paired host key fingerprint is invalid.")
    }
    return value
  }

  private class PinnedTrustManager(private val expected: String) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
      val leaf = chain?.firstOrNull()
        ?: throw CertificateException("The host did not present a certificate.")
      val encoded = leaf.publicKey.encoded ?: throw CertificateException("Missing public key.")
      val spki =
        if (encoded.size == 65 && encoded[0] == 0x04.toByte()) {
          val prefix = hexToBytes(P256_SPKI_PREFIX_HEX)
          ByteArray(prefix.size + encoded.size).also {
            System.arraycopy(prefix, 0, it, 0, prefix.size)
            System.arraycopy(encoded, 0, it, prefix.size, encoded.size)
          }
        } else {
          encoded
        }
      val digest = MessageDigest.getInstance("SHA-256").digest(spki)
      val actual = digest.joinToString("") { "%02x".format(it) }
      if (!constantTimeEquals(actual, expected)) {
        throw CertificateException("The host certificate does not match the paired host key.")
      }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
  }

  private fun hexToBytes(hex: String): ByteArray =
    ByteArray(hex.length / 2) { index ->
      hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }

  private fun constantTimeEquals(left: String, right: String): Boolean {
    if (left.length != right.length) return false
    var difference = 0
    for (index in left.indices) {
      difference = difference or (left[index].code xor right[index].code)
    }
    return difference == 0
  }
}

internal data class T3DirectHttpResult(
  val status: Int,
  val statusText: String,
  val headers: Map<String, String>,
  val body: ByteArray,
  val url: String,
)
