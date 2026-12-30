import ExpoModulesCore
import Foundation

private final class Connection: @unchecked Sendable {
  let id: Int
  var task: URLSessionWebSocketTask?
  var directSocket: T3DirectWebSocket?
  var finished = false
  var requestedCloseCode: Int?
  var failure: String?

  init(id: Int) {
    self.id = id
  }
}

/// A WebSocket client that offers permessage-deflate. React Native's SocketRocket never does,
/// so a large snapshot reached an iPhone uncompressed. URLSession offers the extension on every
/// handshake with no public switch, which is what we want here.
public final class T3WebSocketModule: Module {
  private var connections: [Int: Connection] = [:]
  private var nextId = 1
  private let lock = NSLock()
  private let delegateQueue: OperationQueue = {
    let queue = OperationQueue()
    queue.maxConcurrentOperationCount = 1
    return queue
  }()

  public func definition() -> ModuleDefinition {
    Name("T3WebSocket")
    Events("open", "message", "close", "error")

    Function("connect") { (url: URL, protocols: [String]) -> Int in
      let connection = self.withLock { () -> Connection in
        let connection = Connection(id: self.nextId)
        self.nextId += 1
        self.connections[connection.id] = connection
        return connection
      }
      // A session per socket, invalid as soon as its one task ends: a socket opened after a
      // network change must not inherit connection state from the network before it.
      let session = self.makeSession()
      let task = protocols.isEmpty
        ? session.webSocketTask(with: url)
        : session.webSocketTask(with: url, protocols: protocols)
      session.finishTasksAndInvalidate()
      // The app splits frames at 48 KiB, but older servers and the outdated-host probe send whole
      // messages, so stay well above URLSession's 1 MiB default.
      task.maximumMessageSize = 128 * 1024 * 1024
      self.withLock { connection.task = task }
      task.resume()
      return connection.id
    }

    Function("connectDirect") { (url: String, headersJson: String, targetJson: String) -> Int in
      let headers = try self.directHeaders(headersJson)
      let route = try T3DirectRoute(json: targetJson)
      let socket = try T3DirectWebSocket(url: url, headers: headers, route: route)
      let connection = self.withLock { () -> Connection in
        let connection = Connection(id: self.nextId)
        self.nextId += 1
        connection.directSocket = socket
        self.connections[connection.id] = connection
        return connection
      }
      socket.onOpen = { [weak self] in self?.directOpened(connection) }
      socket.onText = { [weak self] text in self?.directMessage(connection, text: text) }
      socket.onData = { [weak self] data in self?.directMessage(connection, data: data) }
      socket.onError = { [weak self] message in self?.directError(connection, message: message) }
      socket.onClosed = { [weak self] in self?.directClosed(connection) }
      socket.start()
      return connection.id
    }

    // The JS shim rejects a send whose native call returns false, so these must answer with a
    // verdict rather than returning nothing.
    Function("sendText") { (id: Int, text: String) -> Bool in
      guard let connection = self.connection(id) else { return false }
      if let directSocket = connection.directSocket {
        guard directSocket.isWritable else { return false }
        Task { [weak self] in
          do {
            try await directSocket.send(text: text)
          } catch {
            self?.directError(connection, message: error.localizedDescription)
          }
        }
        return true
      }
      guard let task = connection.task else { return false }
      task.send(.string(text)) { [weak self] error in
        if let error { self?.fail(connection, task: task, error: error) }
      }
      return true
    }

    Function("sendBinary") { (id: Int, bytes: Uint8Array) -> Bool in
      guard let connection = self.connection(id) else { return false }
      let data = Data(bytes: bytes.rawPointer, count: bytes.byteLength)
      if let directSocket = connection.directSocket {
        guard directSocket.isWritable else { return false }
        Task { [weak self] in
          do {
            try await directSocket.send(data: data)
          } catch {
            self?.directError(connection, message: error.localizedDescription)
          }
        }
        return true
      }
      guard let task = connection.task else { return false }
      task.send(.data(data)) { [weak self] error in
        if let error { self?.fail(connection, task: task, error: error) }
      }
      return true
    }

    Function("close") { (id: Int, code: Int, reason: String) in
      guard let connection = self.connection(id) else { return }
      if let directSocket = connection.directSocket {
        self.withLock { connection.requestedCloseCode = code }
        directSocket.close()
        self.finishDirect(connection, code: code, reason: directSocket.closeDetail, clean: true)
        return
      }
      // URLSession can only send the codes it names; anything else goes out as a normal closure.
      let closeCode = URLSessionWebSocketTask.CloseCode(rawValue: code).flatMap { $0 == .invalid ? nil : $0 } ?? .normalClosure
      let task = self.withLock { () -> URLSessionWebSocketTask? in
        connection.requestedCloseCode = closeCode.rawValue
        return connection.task
      }
      task?.cancel(with: closeCode, reason: reason.isEmpty ? nil : reason.data(using: .utf8))
    }

    AsyncFunction("scanDirectEnvironments") { () async -> [[String: Any]] in
      let services = await T3DirectDiscovery.scan()
      return services.map { service in
        let txtData = (try? JSONSerialization.data(withJSONObject: service.txt, options: [.sortedKeys]))
          ?? Data("{}".utf8)
        return [
          "name": service.name,
          "serviceType": service.serviceType,
          "serviceDomain": service.serviceDomain,
          "serviceInterface": service.serviceInterface,
          "connectAddress": service.connectAddress,
          "host": service.host,
          "port": service.port,
          "txtJson": String(data: txtData, encoding: .utf8) ?? "{}",
          "transport": service.transport,
        ]
      }
    }

    AsyncFunction("sendDirectHttp") { (requestJson: String, body: Data) async throws -> [String: Any] in
      guard let requestData = requestJson.data(using: .utf8),
        let object = try JSONSerialization.jsonObject(with: requestData) as? [String: Any]
      else {
        throw T3DirectTransportError.invalidRequest
      }
      func text(_ key: String) -> String {
        object[key] as? String ?? ""
      }
      let route = T3DirectRoute(
        hostKeyFingerprint: text("hostKeyFingerprint"),
        tlsTrust: text("tlsTrust"),
        transport: text("transport"),
        serviceName: text("serviceName"),
        serviceType: text("serviceType"),
        serviceDomain: text("serviceDomain"),
        serviceInterface: text("serviceInterface"),
        connectAddress: text("connectAddress")
      )
      let headers = try self.directHeaders(text("headersJson"))
      let request = T3DirectHTTPRequest(
        url: text("url"),
        method: text("method"),
        headers: headers,
        body: body,
        route: route
      )
      let response = try await T3DirectTransport.sendHTTP(request)
      let headersData = (try? JSONSerialization.data(
        withJSONObject: response.headers,
        options: [.sortedKeys]
      )) ?? Data("{}".utf8)
      return [
        "status": response.status,
        "statusText": response.statusText,
        "headersJson": String(data: headersData, encoding: .utf8) ?? "{}",
        "body": response.body,
        "url": response.url,
      ]
    }

    OnDestroy {
      let connections = self.withLock { Array(self.connections.values) }
      for connection in connections {
        connection.directSocket?.close()
      }
      for task in connections.compactMap(\.task) {
        task.cancel()
      }
    }
  }

  private func makeSession() -> URLSession {
    let configuration = URLSessionConfiguration.ephemeral
    // Dev clients register URLProtocol classes that intercept the upgrade and drop the socket.
    configuration.protocolClasses = []
    return URLSession(configuration: configuration, delegate: SessionDelegate(module: self), delegateQueue: delegateQueue)
  }

  private func connection(_ id: Int) -> Connection? {
    withLock { connections[id] }
  }

  private func connection(for task: URLSessionTask) -> Connection? {
    withLock { connections.values.first { $0.task === task } }
  }

  private func withLock<T>(_ body: () -> T) -> T {
    lock.lock()
    defer { lock.unlock() }
    return body()
  }

  private func directHeaders(_ raw: String) throws -> [String: String] {
    guard let data = raw.data(using: .utf8),
      let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
      throw T3DirectTransportError.invalidRequest
    }
    var headers: [String: String] = [:]
    for (name, value) in object {
      guard let text = value as? String else {
        throw T3DirectTransportError.invalidRequest
      }
      headers[name] = text
    }
    return headers
  }

  private func directOpened(_ connection: Connection) {
    let live = withLock { !connection.finished }
    guard live else { return }
    sendEvent("open", ["id": connection.id])
  }

  private func directMessage(_ connection: Connection, text: String) {
    let live = withLock { !connection.finished }
    guard live else { return }
    sendEvent("message", ["id": connection.id, "text": text])
  }

  private func directMessage(_ connection: Connection, data: Data) {
    let live = withLock { !connection.finished }
    guard live else { return }
    sendEvent("message", ["id": connection.id, "data": data])
  }

  private func directError(_ connection: Connection, message: String) {
    let live = withLock { () -> Bool in
      guard !connection.finished else { return false }
      if connection.failure == nil { connection.failure = message }
      return true
    }
    guard live else { return }
    sendEvent("error", ["id": connection.id, "message": message])
  }

  private func directClosed(_ connection: Connection) {
    let (requested, failure) = withLock {
      (connection.requestedCloseCode, connection.failure)
    }
    let detail = connection.directSocket?.closeDetail ?? ""
    let peerClose = connection.directSocket?.peerClose
    finishDirect(
      connection,
      code: requested ?? peerClose ?? (failure == nil ? 1005 : 1006),
      reason: detail,
      clean: requested != nil || peerClose != nil
    )
  }

  private func finishDirect(_ connection: Connection, code: Int, reason: String, clean: Bool) {
    let first = withLock { () -> Bool in
      guard !connection.finished else { return false }
      connection.finished = true
      connections.removeValue(forKey: connection.id)
      return true
    }
    guard first else { return }
    sendEvent("close", ["id": connection.id, "code": code, "reason": reason, "wasClean": clean])
  }

  private func receive(on connection: Connection, task: URLSessionWebSocketTask) {
    task.receive { [weak self] result in
      guard let self else { return }
      switch result {
      case .success(.string(let text)):
        self.sendEvent("message", ["id": connection.id, "text": text])
        self.receive(on: connection, task: task)
      case .success(.data(let data)):
        self.sendEvent("message", ["id": connection.id, "data": data])
        self.receive(on: connection, task: task)
      case .success:
        self.receive(on: connection, task: task)
      case .failure(let error):
        self.fail(connection, task: task, error: error)
      }
    }
  }

  /// Every ending is reported once, from the delegate. A receive or send failure on a task that is
  /// still running (an oversized message, for one) gets no delegate callback until it is cancelled.
  private func fail(_ connection: Connection, task: URLSessionWebSocketTask, error: Error) {
    let live = withLock { () -> Bool in
      guard !connection.finished else { return false }
      if connection.failure == nil { connection.failure = error.localizedDescription }
      return true
    }
    guard live, task.state == .running else { return }
    task.cancel()
  }

  fileprivate func didOpen(task: URLSessionWebSocketTask) {
    guard let connection = connection(for: task) else { return }
    sendEvent("open", ["id": connection.id])
    // Not before the upgrade: a receive that fails while connecting would cancel the task, and
    // JavaScript drops a message that reaches it ahead of "open".
    receive(on: connection, task: task)
  }

  fileprivate func didClose(task: URLSessionWebSocketTask, code: URLSessionWebSocketTask.CloseCode, reason: Data?) {
    guard let connection = connection(for: task) else { return }
    finish(connection, code: code.rawValue, reason: reason.flatMap { String(data: $0, encoding: .utf8) } ?? "", clean: true)
  }

  fileprivate func didComplete(task: URLSessionTask, error: Error?) {
    guard let connection = connection(for: task) else { return }
    let (requested, failure) = withLock { (connection.requestedCloseCode, connection.failure) }
    if requested == nil, let message = failure ?? error?.localizedDescription {
      sendEvent("error", ["id": connection.id, "message": message])
    }
    // A task that ends without a close frame is an abnormal closure, as in browsers; one we
    // cancelled ourselves reports the code we asked for.
    finish(connection, code: requested ?? (error == nil && failure == nil ? 1005 : 1006), reason: "", clean: requested != nil)
  }

  private func finish(_ connection: Connection, code: Int, reason: String, clean: Bool) {
    let first = withLock { () -> Bool in
      if connection.finished { return false }
      connection.finished = true
      connections.removeValue(forKey: connection.id)
      return true
    }
    guard first else { return }
    sendEvent("close", ["id": connection.id, "code": code, "reason": reason, "wasClean": clean])
  }
}

private final class SessionDelegate: NSObject, URLSessionWebSocketDelegate {
  weak var module: T3WebSocketModule?

  init(module: T3WebSocketModule) {
    self.module = module
  }

  func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didOpenWithProtocol protocol: String?) {
    module?.didOpen(task: webSocketTask)
  }

  func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didCloseWith closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
    module?.didClose(task: webSocketTask, code: closeCode, reason: reason)
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    module?.didComplete(task: task, error: error)
  }
}
