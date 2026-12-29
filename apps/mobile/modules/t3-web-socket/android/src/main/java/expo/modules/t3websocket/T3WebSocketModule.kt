package expo.modules.t3websocket

import android.content.Context
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.util.concurrent.ConcurrentHashMap
import org.json.JSONObject

private class DirectConnection(
  val id: Int,
  val socket: T3DirectWebSocket,
) {
  val lock = Any()
  var finished = false
  var requestedCloseCode: Int? = null
  var failure: String? = null
}

class T3WebSocketModule : Module() {
  private val lock = Any()
  private var nextId = 1
  private val connections = ConcurrentHashMap<Int, DirectConnection>()

  override fun definition() = ModuleDefinition {
    Name("T3WebSocket")
    Events("open", "message", "close", "error")

    Function("connectDirect") { url: String, headersJson: String, targetJson: String ->
      val context = requireContext()
      val headers = parseHeaders(headersJson)
      val route = T3DirectRoute.parse(targetJson)
      val id = synchronized(lock) { nextId++ }
      lateinit var connection: DirectConnection
      val socket = T3DirectWebSocket(
        url,
        headers,
        route,
        context,
        object : T3DirectWebSocketListener {
          override fun onOpen() {
            synchronized(connection.lock) {
              if (!connection.finished) {
                sendEvent("open", mapOf("id" to connection.id))
              }
            }
          }

          override fun onText(text: String) {
            synchronized(connection.lock) {
              if (!connection.finished) {
                sendEvent("message", mapOf("id" to connection.id, "text" to text))
              }
            }
          }

          override fun onBinary(data: ByteArray) {
            synchronized(connection.lock) {
              if (!connection.finished) {
                sendEvent("message", mapOf("id" to connection.id, "data" to data))
              }
            }
          }

          override fun onFailure(message: String) {
            emitError(connection, message)
            finishConnection(connection, 1006, "", false)
          }

          override fun onClosed(code: Int, reason: String) {
            val requested = synchronized(connection.lock) { connection.requestedCloseCode }
            val failure = synchronized(connection.lock) { connection.failure }
            val closeCode = requested ?: if (failure == null) code else 1006
            finishConnection(
              connection,
              closeCode,
              reason,
              requested != null || closeCode == 1000 || closeCode == 1001,
            )
          }
        },
      )
      connection = DirectConnection(id, socket)
      connections[id] = connection
      socket.start()
      id
    }

    Function("sendText") { id: Int, text: String ->
      val connection = connections[id] ?: return@Function false
      connection.socket.sendText(text)
    }

    Function("sendBinary") { id: Int, bytes: ByteArray ->
      val connection = connections[id] ?: return@Function false
      connection.socket.sendBinary(bytes)
    }

    Function("close") { id: Int, code: Int, reason: String ->
      val connection = connections[id] ?: return@Function
      synchronized(connection.lock) {
        connection.requestedCloseCode = code
      }
      connection.socket.close()
      finishConnection(connection, code, reason, true)
    }

    AsyncFunction("scanDirectEnvironments") {
      val context = requireContext()
      T3DirectTransport.scan(context).map { service ->
        val txt = JSONObject()
        for ((key, value) in service.txt) txt.put(key, value)
        mapOf(
          "name" to service.name,
          "serviceType" to service.serviceType,
          "serviceDomain" to service.serviceDomain,
          "serviceInterface" to service.serviceInterface,
          "connectAddress" to service.connectAddress,
          "host" to service.host,
          "port" to service.port,
          "txtJson" to txt.toString(),
          "transport" to service.transport,
        )
      }
    }

    AsyncFunction("sendDirectHttp") { requestJson: String, body: ByteArray ->
      val context = requireContext()
      val request = JSONObject(requestJson)
      fun text(key: String): String = request.optString(key, "")
      val route = T3DirectRoute(
        hostKeyFingerprint = text("hostKeyFingerprint"),
        tlsTrust = text("tlsTrust"),
        transport = text("transport"),
        serviceName = text("serviceName"),
        serviceType = text("serviceType"),
        serviceDomain = text("serviceDomain"),
        serviceInterface = text("serviceInterface"),
        connectAddress = text("connectAddress"),
      )
      val result = T3DirectTransport.sendHttp(
        context,
        route,
        text("method"),
        text("url"),
        parseHeaders(text("headersJson")),
        body,
      )
      val headers = JSONObject()
      for ((name, value) in result.headers) headers.put(name, value)
      mapOf(
        "status" to result.status,
        "statusText" to result.statusText,
        "headersJson" to headers.toString(),
        "body" to result.body,
        "url" to result.url,
      )
    }

    OnDestroy {
      for (connection in connections.values) {
        connection.socket.close()
      }
      connections.clear()
    }
  }

  private fun requireContext(): Context =
    requireNotNull(appContext.reactContext?.applicationContext) { "The app is not active." }

  private fun parseHeaders(raw: String): Map<String, String> {
    if (raw.isEmpty()) return emptyMap()
    val objectValue = JSONObject(raw)
    val headers = LinkedHashMap<String, String>()
    for (key in objectValue.keys()) {
      val value = objectValue.opt(key)
      require(value is String) { "Direct transport headers must be strings." }
      headers[key] = value
    }
    return headers
  }

  private fun emitError(connection: DirectConnection, message: String) {
    synchronized(connection.lock) {
      if (connection.finished) return
      if (connection.failure == null) connection.failure = message
      sendEvent("error", mapOf("id" to connection.id, "message" to message))
    }
  }

  private fun finishConnection(
    connection: DirectConnection,
    code: Int,
    reason: String,
    clean: Boolean,
  ) {
    synchronized(connection.lock) {
      if (connection.finished) return
      connection.finished = true
      connections.remove(connection.id)
      sendEvent(
        "close",
        mapOf(
          "id" to connection.id,
          "code" to code,
          "reason" to reason,
          "wasClean" to clean,
        ),
      )
    }
  }
}
