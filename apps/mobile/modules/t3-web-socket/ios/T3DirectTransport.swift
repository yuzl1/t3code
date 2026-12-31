import CryptoKit
import Foundation
import Network
import Security

struct T3DirectRoute: Equatable, Sendable {
  let hostKeyFingerprint: String
  let tlsTrust: String
  let transport: String
  let serviceName: String
  let serviceType: String
  let serviceDomain: String
  let serviceInterface: String
  let connectAddress: String

  var requiresRouteAwareTransport: Bool {
    !hostKeyFingerprint.isEmpty
      || !tlsTrust.isEmpty
      || !transport.isEmpty
      || !serviceName.isEmpty
      || !serviceType.isEmpty
      || !serviceDomain.isEmpty
      || !serviceInterface.isEmpty
      || !connectAddress.isEmpty
  }

  var pinsHost: Bool {
    tlsTrust == "pinned-host"
  }

  init(
    hostKeyFingerprint: String = "",
    tlsTrust: String = "",
    transport: String = "",
    serviceName: String = "",
    serviceType: String = "",
    serviceDomain: String = "",
    serviceInterface: String = "",
    connectAddress: String = ""
  ) {
    self.hostKeyFingerprint = hostKeyFingerprint
    self.tlsTrust = tlsTrust
    self.transport = transport
    self.serviceName = serviceName
    self.serviceType = serviceType
    self.serviceDomain = serviceDomain
    self.serviceInterface = serviceInterface
    self.connectAddress = connectAddress
  }

  init(json: String) throws {
    if json.isEmpty {
      self.init()
      return
    }
    guard let data = json.data(using: .utf8),
      let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
      throw T3DirectTransportError.invalidTarget
    }
    func value(_ key: String) -> String {
      object[key] as? String ?? ""
    }
    self.init(
      hostKeyFingerprint: value("hostKeyFingerprint"),
      tlsTrust: value("tlsTrust"),
      transport: value("transport"),
      serviceName: value("serviceName"),
      serviceType: value("serviceType"),
      serviceDomain: value("serviceDomain"),
      serviceInterface: value("serviceInterface"),
      connectAddress: value("connectAddress")
    )
  }
}

struct T3DirectHTTPRequest: Sendable {
  let url: String
  let method: String
  let headers: [String: String]
  let body: Data
  let route: T3DirectRoute
}

struct T3DirectHTTPResponse: Sendable {
  let status: Int
  let statusText: String
  let headers: [String: String]
  let body: Data
  let url: String
}

struct T3ScannedDirectService: Sendable {
  let name: String
  let serviceType: String
  let serviceDomain: String
  let serviceInterface: String
  let connectAddress: String
  let host: String
  let port: Int
  let txt: [String: String]
  let transport: String
}

enum T3DirectTransportError: LocalizedError {
  case invalidTarget
  case invalidURL
  case invalidRequest
  case invalidResponse
  case connectionClosed
  case timeout
  case unsupportedRoute(String)
  case tlsPinRequired
  case tlsPinMismatch
  case webSocketRejected
  case webSocketProtocol(String)

  var errorDescription: String? {
    switch self {
    case .invalidTarget:
      return "The direct transport target is invalid."
    case .invalidURL:
      return "The direct transport URL is invalid."
    case .invalidRequest:
      return "The direct HTTP request is invalid."
    case .invalidResponse:
      return "The host returned an invalid HTTP response."
    case .connectionClosed:
      return "The direct connection closed before the response completed."
    case .timeout:
      return "The direct connection timed out."
    case .unsupportedRoute(let detail):
      return detail
    case .tlsPinRequired:
      return "The direct route is missing a valid host key fingerprint."
    case .tlsPinMismatch:
      return "The host certificate does not match the paired device's key."
    case .webSocketRejected:
      return "The host rejected the WebSocket handshake."
    case .webSocketProtocol(let detail):
      return detail
    }
  }
}

private let t3P256SpkiPrefix: [UInt8] = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]

private func t3SPKIFingerprint(for certificate: SecCertificate) -> String? {
  guard let key = SecCertificateCopyKey(certificate),
    let raw = SecKeyCopyExternalRepresentation(key, nil) as Data?
  else { return nil }
  let spki: Data
  if raw.count == 65, raw.first == 0x04 {
    spki = Data(t3P256SpkiPrefix) + raw
  } else if raw.count == 91, raw.starts(with: t3P256SpkiPrefix) {
    spki = raw
  } else {
    return nil
  }
  return SHA256.hash(data: spki).map { String(format: "%02x", $0) }.joined()
}

private func t3TLS13Options(
  for route: T3DirectRoute,
  serverName: String?
) throws -> NWProtocolTLS.Options {
  let options = NWProtocolTLS.Options()
  let security = options.securityProtocolOptions
  sec_protocol_options_set_min_tls_protocol_version(security, .TLSv13)
  sec_protocol_options_set_max_tls_protocol_version(security, .TLSv13)
  sec_protocol_options_add_tls_application_protocol(security, "http/1.1")
  if let serverName, !serverName.isEmpty {
    sec_protocol_options_set_tls_server_name(security, serverName)
  }

  if route.pinsHost {
    let expected = route.hostKeyFingerprint.lowercased()
    let hexCharacters = CharacterSet(charactersIn: "0123456789abcdef")
    guard expected.count == 64,
      expected.unicodeScalars.allSatisfy({ hexCharacters.contains($0) })
    else {
      throw T3DirectTransportError.tlsPinRequired
    }
    sec_protocol_options_set_verify_block(
      security,
      { _, secTrust, complete in
        let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
        guard
          let certificates = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
          let leaf = certificates.first,
          let fingerprint = t3SPKIFingerprint(for: leaf)
        else {
          complete(false)
          return
        }
        complete(timingSafeEqualHex(fingerprint, expected))
      },
      DispatchQueue.global(qos: .userInitiated)
    )
  }
  return options
}

private func timingSafeEqualHex(_ left: String, _ right: String) -> Bool {
  guard left.utf8.count == right.utf8.count else { return false }
  var difference: UInt8 = 0
  for (a, b) in zip(left.utf8, right.utf8) {
    difference |= a ^ b
  }
  return difference == 0
}

private func t3IsAwdlInterface(_ name: String) -> Bool {
  let lower = name.lowercased()
  guard lower.hasPrefix("awdl") else { return false }
  return lower.dropFirst(4).allSatisfy { $0.isNumber }
}

private func t3IsIPv6LinkLocal(_ value: String) -> Bool {
  var host = value.trimmingCharacters(in: .whitespacesAndNewlines)
  if host.hasPrefix("["), host.hasSuffix("]") {
    host.removeFirst()
    host.removeLast()
  }
  if let percent = host.firstIndex(of: "%") {
    host = String(host[..<percent])
  }
  guard host.contains(":") else { return false }
  let head =
    host.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
    .first.map(String.init) ?? ""
  guard let prefix = UInt16(head, radix: 16) else { return false }
  return (prefix & 0xffc0) == 0xfe80
}

private func t3TLSName(for host: String?) -> String? {
  guard let host else { return nil }
  let bare = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
  guard !bare.isEmpty, !bare.contains(":") else { return nil }
  let parts = bare.split(separator: ".", omittingEmptySubsequences: false)
  if parts.count == 4, parts.allSatisfy({ Int($0) != nil }) {
    return nil
  }
  return bare
}

private func t3DirectParameters(
  for route: T3DirectRoute,
  interface: NWInterface?,
  serverName: String?
) throws -> NWParameters {
  let tls = try t3TLS13Options(for: route, serverName: serverName)
  let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
  parameters.includePeerToPeer = route.transport == "awdl"
  if let interface {
    parameters.requiredInterface = interface
  }
  return parameters
}

private final class T3PathProbe: @unchecked Sendable {
  private let monitor = NWPathMonitor()
  private let queue = DispatchQueue(label: "com.t3tools.direct.path-probe")
  private let lock = NSLock()
  private var continuation: CheckedContinuation<NWPath?, Never>?
  private var timeout: DispatchWorkItem?

  func run(timeoutSeconds: TimeInterval = 0.75) async -> NWPath? {
    await withCheckedContinuation { continuation in
      lock.withLock {
        self.continuation = continuation
      }
      monitor.pathUpdateHandler = { [weak self] path in
        self?.finish(path)
      }
      let work = DispatchWorkItem { [weak self] in
        self?.finish(nil)
      }
      lock.withLock {
        timeout = work
      }
      monitor.start(queue: queue)
      queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: work)
    }
  }

  private func finish(_ path: NWPath?) {
    let pending = lock.withLock { () -> CheckedContinuation<NWPath?, Never>? in
      guard let continuation = self.continuation else { return nil }
      self.continuation = nil
      timeout?.cancel()
      timeout = nil
      return continuation
    }
    guard let pending else { return }
    monitor.cancel()
    pending.resume(returning: path)
  }
}

private func t3LanInterface(in interfaces: [NWInterface]) -> NWInterface? {
  interfaces.first(where: { $0.type == .wifi })
    ?? interfaces.first(where: { $0.type == .wiredEthernet })
}

private func t3Interface(for route: T3DirectRoute) async throws -> NWInterface? {
  // AWDL and USB only work on the interface they name; LAN works on whatever
  // local network the device is on, so a stale recorded name must not block it.
  let strict = route.transport == "awdl" || route.transport == "usb"
  guard !route.serviceInterface.isEmpty || strict else { return nil }
  guard let path = await T3PathProbe().run() else {
    if strict {
      throw T3DirectTransportError.unsupportedRoute(
        "The selected local network interface is unavailable.")
    }
    // Without a path report the system-chosen interface is the best guess.
    return nil
  }
  let interfaces = path.availableInterfaces
  if !route.serviceInterface.isEmpty {
    guard let exact = interfaces.first(where: { $0.name == route.serviceInterface }) else {
      if route.transport == "lan" { return t3LanInterface(in: interfaces) }
      throw T3DirectTransportError.unsupportedRoute(
        "The selected local network interface is unavailable.")
    }
    if route.transport == "awdl" && !t3IsAwdlInterface(exact.name) {
      throw T3DirectTransportError.unsupportedRoute(
        "The selected local network interface is not an AWDL link.")
    }
    if route.transport == "lan" && t3IsAwdlInterface(exact.name) {
      return t3LanInterface(in: interfaces)
    }
    if route.transport == "usb" && exact.type != .wiredEthernet {
      throw T3DirectTransportError.unsupportedRoute(
        "The selected local network interface is not a USB network link.")
    }
    return exact
  }
  switch route.transport {
  case "awdl":
    guard let awdl = interfaces.first(where: { t3IsAwdlInterface($0.name) }) else {
      throw T3DirectTransportError.unsupportedRoute(
        "The AWDL interface is unavailable on this device or network path.")
    }
    return awdl
  case "usb":
    guard let usb = interfaces.first(where: { $0.type == .wiredEthernet }) else {
      throw T3DirectTransportError.unsupportedRoute(
        "The USB network interface is unavailable on this device.")
    }
    return usb
  case "lan":
    return t3LanInterface(in: interfaces)
  default:
    return nil
  }
}

/**
 * Endpoints for one route, best first.
 *
 * A bonjour-listed host is dialed by its service identity first: the name is
 * resolved again on every attempt, while the recorded `connectAddress` is a
 * snapshot of where the host was when the client last learned the route. That
 * snapshot goes stale as soon as either side changes network, which used to
 * leave the client dialing an address that no longer exists.
 *
 * A stale service instance name strands a LAN route the same way, so the
 * advertised host name (also resolved fresh, straight from mDNS) and the
 * recorded address both follow it.
 */
private func t3Endpoints(for route: T3DirectRoute, url: URL, interface: NWInterface?) throws
  -> [NWEndpoint]
{
  let scheme = url.scheme?.lowercased()
  let portNumber = url.port ?? (scheme == "https" || scheme == "wss" ? 443 : 80)
  guard let port = NWEndpoint.Port(rawValue: UInt16(portNumber)) else {
    throw T3DirectTransportError.invalidURL
  }
  var address: NWEndpoint?
  var addressError: Error?
  do {
    address = try t3AddressEndpoint(for: route, port: port, interface: interface)
  } catch {
    addressError = error
  }
  let service = t3ServiceEndpoint(for: route, interface: interface)
  let namedHost = url.host.flatMap { host -> NWEndpoint? in
    guard !host.isEmpty, !t3IsAddressLiteral(host) else { return nil }
    return .hostPort(host: NWEndpoint.Host(host), port: port)
  }
  var endpoints: [NWEndpoint]
  if route.transport == "awdl" || route.transport == "usb" {
    // These transports only work on the interface they name, so the recorded
    // address is the only endpoint that honours it.
    endpoints = [address, service].compactMap { $0 }
  } else if let service {
    // The service record already carries the name, resolved fresh, but its
    // instance name can outlive the directory entry; the host name and the
    // recorded address are the fallbacks that keep the route reachable.
    endpoints = [service, namedHost, address].compactMap { $0 }
  } else {
    endpoints = [namedHost, address].compactMap { $0 }
  }
  var unique: [NWEndpoint] = []
  for endpoint in endpoints where !unique.contains(where: { "\($0)" == "\(endpoint)" }) {
    unique.append(endpoint)
  }
  guard !unique.isEmpty else {
    throw addressError ?? T3DirectTransportError.invalidURL
  }
  return unique
}

private func t3IsAddressLiteral(_ host: String) -> Bool {
  host.contains(":") || host.allSatisfy({ $0.isNumber || $0 == "." })
}

private func t3ServiceEndpoint(for route: T3DirectRoute, interface: NWInterface?) -> NWEndpoint? {
  guard !route.serviceName.isEmpty, !route.serviceType.isEmpty else { return nil }
  let domainBase = route.serviceDomain.trimmingCharacters(in: CharacterSet(charactersIn: "."))
  let domain = domainBase.isEmpty ? "local." : "\(domainBase)."
  let type = route.serviceType.hasSuffix(".") ? route.serviceType : "\(route.serviceType)."
  return .service(
    name: route.serviceName,
    type: type,
    domain: domain,
    interface: interface
  )
}

private func t3AddressEndpoint(
  for route: T3DirectRoute,
  port: NWEndpoint.Port,
  interface: NWInterface?
) throws -> NWEndpoint? {
  guard !route.connectAddress.isEmpty else { return nil }
  guard let connectHost = t3CleanConnectAddress(route.connectAddress) else {
    throw T3DirectTransportError.invalidTarget
  }
  if let percent = route.connectAddress.firstIndex(of: "%") {
    let scope = String(route.connectAddress[route.connectAddress.index(after: percent)...])
    if let interface, scope != interface.name {
      throw T3DirectTransportError.unsupportedRoute(
        "The direct address scope does not match the selected local interface.")
    }
  }
  if route.transport == "awdl" {
    guard t3IsAwdlInterface(route.serviceInterface),
      t3IsIPv6LinkLocal(route.connectAddress)
    else {
      throw T3DirectTransportError.unsupportedRoute(
        "The AWDL route requires an AWDL interface and an IPv6 link-local address.")
    }
  }
  return .hostPort(host: NWEndpoint.Host(connectHost), port: port)
}

/**
 * Open the first endpoint that accepts a connection. Only the connect phase
 * moves on to the next endpoint, so a request is never sent twice.
 *
 * The leading attempts stay well inside the client's 2.5s route check, so a
 * stale first endpoint still leaves room for the next one to answer.
 */
private func t3OpenAny(_ endpoints: [NWEndpoint], parameters: NWParameters) async throws
  -> T3NWConnection
{
  var lastError: Error = T3DirectTransportError.invalidURL
  for (index, endpoint) in endpoints.enumerated() {
    let isLast = index == endpoints.count - 1
    do {
      return try await T3NWConnection.open(
        endpoint: endpoint,
        parameters: parameters,
        timeout: isLast ? 10 : 1
      )
    } catch {
      lastError = error
    }
  }
  throw lastError
}

private func t3CleanHost(_ value: String) -> String? {
  var host = value.trimmingCharacters(in: .whitespacesAndNewlines)
  if host.hasPrefix("["), host.hasSuffix("]") {
    host.removeFirst()
    host.removeLast()
  }
  if let percent = host.firstIndex(of: "%") {
    host = String(host[..<percent])
  }
  guard !host.isEmpty, host != "::1", host != "::", host != "0.0.0.0",
    !host.hasPrefix("127.")
  else { return nil }
  return host
}

private func t3CleanConnectAddress(_ value: String) -> String? {
  let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmed.isEmpty, trimmed.count <= 253 else { return nil }
  guard !trimmed.contains(where: { $0.isWhitespace || "/?#@".contains($0) }) else { return nil }
  if let percent = trimmed.firstIndex(of: "%") {
    let scope = String(trimmed[trimmed.index(after: percent)...])
    guard !scope.isEmpty, scope.count <= 64,
      scope.allSatisfy({ $0.isLetter || $0.isNumber || "_.:-".contains($0) })
    else { return nil }
  }
  guard let clean = t3CleanHost(trimmed) else { return nil }
  let lower = clean.lowercased()
  guard lower != "localhost", !lower.hasSuffix(".localhost") else { return nil }
  if clean.contains(":") {
    guard clean.allSatisfy({ $0.isHexDigit || $0 == ":" || $0 == "." }) else { return nil }
    return clean
  }
  let parts = clean.split(separator: ".", omittingEmptySubsequences: false)
  if parts.allSatisfy({ Int($0) != nil }) {
    guard parts.count == 4,
      parts.allSatisfy({
        guard let number = Int($0), number >= 0, number <= 255 else { return false }
        return String(number) == $0
      })
    else { return nil }
    return clean
  }
  guard !lower.hasPrefix("."), !lower.hasSuffix("."), !lower.contains(".."),
    !lower.hasPrefix("-"), !lower.hasSuffix("-")
  else { return nil }
  return clean
}

private func t3CleanAdvertisedHost(_ value: String) -> String? {
  let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmed.isEmpty, trimmed.count <= 255,
    !trimmed.contains(where: { $0.isWhitespace || "/?#@".contains($0) })
  else { return nil }
  guard let clean = t3CleanHost(trimmed) else { return nil }
  let lower = clean.lowercased()
  guard lower != "localhost", !lower.hasSuffix(".localhost") else { return nil }
  return clean
}

private func t3HostString(_ host: NWEndpoint.Host) -> String {
  switch host {
  case .name(let value, _):
    return value
  case .ipv4(let value):
    return "\(value)"
  case .ipv6(let value):
    return "\(value)"
  @unknown default:
    return "\(host)"
  }
}

private final class T3OpenGate: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<T3NWConnection, Error>?
  private var pending: Result<T3NWConnection, Error>?

  init(_ continuation: CheckedContinuation<T3NWConnection, Error>) {
    self.continuation = continuation
  }

  func resolve(_ result: Result<T3NWConnection, Error>) {
    lock.lock()
    let continuation: CheckedContinuation<T3NWConnection, Error>?
    if let waiting = self.continuation {
      self.continuation = nil
      continuation = waiting
    } else {
      if pending == nil { pending = result }
      continuation = nil
    }
    lock.unlock()
    continuation?.resume(with: result)
  }
}

private final class T3NWConnection: @unchecked Sendable {
  let connection: NWConnection
  let queue: DispatchQueue

  init(_ connection: NWConnection, queue: DispatchQueue) {
    self.connection = connection
    self.queue = queue
  }

  static func open(
    endpoint: NWEndpoint,
    parameters: NWParameters,
    timeout: TimeInterval = 10
  ) async throws -> T3NWConnection {
    let queue = DispatchQueue(label: "com.t3tools.direct.connection", qos: .userInitiated)
    let connection = NWConnection(to: endpoint, using: parameters)
    let timer = DispatchWorkItem {
      connection.cancel()
    }
    queue.asyncAfter(deadline: .now() + timeout, execute: timer)
    do {
      let opened = try await withCheckedThrowingContinuation {
        (continuation: CheckedContinuation<T3NWConnection, Error>) in
        let gate = T3OpenGate(continuation)
        connection.stateUpdateHandler = { state in
          switch state {
          case .ready:
            timer.cancel()
            gate.resolve(.success(T3NWConnection(connection, queue: queue)))
          case .failed(let error):
            timer.cancel()
            gate.resolve(.failure(error))
          case .cancelled:
            timer.cancel()
            gate.resolve(.failure(T3DirectTransportError.connectionClosed))
          case .waiting(let error):
            if case .dns(_) = error {
              return
            }
          default:
            break
          }
        }
        connection.start(queue: queue)
      }
      return opened
    } catch {
      connection.cancel()
      throw error
    }
  }

  func send(_ data: Data) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
      connection.send(content: data, completion: .contentProcessed { error in
        if let error {
          continuation.resume(throwing: error)
        } else {
          continuation.resume()
        }
      })
    }
  }

  func sendChunks(_ data: Data) async throws {
    guard !data.isEmpty else { return }
    let chunkSize = 256 * 1024
    var offset = data.startIndex
    while offset < data.endIndex {
      let end = data.index(offset, offsetBy: chunkSize, limitedBy: data.endIndex) ?? data.endIndex
      try await send(data.subdata(in: offset..<end))
      offset = end
    }
  }

  func receive() async throws -> (Data, Bool) {
    try await withCheckedThrowingContinuation {
      (continuation: CheckedContinuation<(Data, Bool), Error>) in
      connection.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) {
        data, _, isComplete, error in
        if let error {
          continuation.resume(throwing: error)
        } else {
          continuation.resume(returning: (data ?? Data(), isComplete))
        }
      }
    }
  }

  func cancel() {
    connection.cancel()
  }
}

private func t3ParseHeaders(_ block: Data) -> [String: String]? {
  let bytes = [UInt8](block)
  let text = String(decoding: bytes, as: UTF8.self)
  let lines = text.components(separatedBy: "\r\n")
  guard let statusLine = lines.first, statusLine.hasPrefix("HTTP/") else { return nil }
  var headers: [String: String] = [:]
  for line in lines.dropFirst() where !line.isEmpty {
    guard let separator = line.firstIndex(of: ":") else { return nil }
    let name = line[..<separator].trimmingCharacters(in: .whitespaces).lowercased()
    let value = line[line.index(after: separator)...]
      .trimmingCharacters(in: .whitespaces)
    guard !name.isEmpty else { return nil }
    if let previous = headers[name] {
      headers[name] = "\(previous), \(value)"
    } else {
      headers[name] = value
    }
  }
  return headers
}

private func t3ParseStatusLine(_ block: Data) -> (Int, String)? {
  let bytes = [UInt8](block)
  guard let end = block.range(of: Data("\r\n".utf8))?.lowerBound else { return nil }
  let line = String(decoding: bytes[..<end], as: UTF8.self)
  let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
  guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), let status = Int(parts[1]),
    (100...999).contains(status)
  else { return nil }
  return (status, parts.count > 2 ? String(parts[2]) : "")
}

private func t3HeaderEnd(in data: Data) -> Range<Data.Index>? {
  data.range(of: Data("\r\n\r\n".utf8))
}

private func t3DecodeChunked(_ body: Data, requireComplete: Bool) -> (Data, Bool)? {
  let marker = Data("\r\n".utf8)
  var offset = body.startIndex
  var output = Data()
  while true {
    guard let lineEnd = body.range(of: marker, in: offset..<body.endIndex) else {
      return requireComplete ? nil : (output, false)
    }
    let line = String(decoding: body[offset..<lineEnd.lowerBound], as: UTF8.self)
    let sizeToken = line.split(separator: ";", maxSplits: 1).first.map(String.init) ?? ""
    guard let size = Int(sizeToken.trimmingCharacters(in: .whitespaces), radix: 16), size >= 0
    else { return nil }
    offset = lineEnd.upperBound
    if size == 0 {
      if body[offset...].starts(with: marker) {
        return (output, true)
      }
      guard let trailers = body.range(of: Data("\r\n\r\n".utf8), in: offset..<body.endIndex) else {
        return requireComplete ? nil : (output, false)
      }
      _ = trailers
      return (output, true)
    }
    guard let chunkEnd = body.index(offset, offsetBy: size, limitedBy: body.endIndex) else {
      guard !requireComplete else { return nil }
      return (output, false)
    }
    output.append(body[offset..<chunkEnd])
    offset = chunkEnd
    guard body[offset...].starts(with: marker) else {
      return requireComplete ? nil : (output, false)
    }
    offset = body.index(offset, offsetBy: 2)
  }
}

private func t3ParseHTTPResponse(
  _ data: Data,
  method: String,
  connectionClosed: Bool
) -> T3DirectHTTPResponse? {
  var remaining = data
  while true {
    guard let headerRange = t3HeaderEnd(in: remaining) else { return nil }
    let headerBlock = remaining[..<headerRange.lowerBound]
    guard let (status, statusText) = t3ParseStatusLine(Data(headerBlock)),
      let headers = t3ParseHeaders(Data(headerBlock))
    else { return nil }
    var body = Data(remaining[headerRange.upperBound...])
    if (100...199).contains(status) {
      remaining = body
      continue
    }
    let noBody =
      method.uppercased() == "HEAD" || status == 204 || status == 205 || status == 304
    if noBody {
      return T3DirectHTTPResponse(
        status: status, statusText: statusText, headers: headers, body: Data(), url: "")
    }
    let transferEncoding = headers["transfer-encoding"]?.lowercased() ?? ""
    if transferEncoding.split(separator: ",").contains(where: {
      $0.trimmingCharacters(in: .whitespaces) == "chunked"
    }) {
      guard let (decoded, complete) = t3DecodeChunked(body, requireComplete: connectionClosed)
      else { return nil }
      if complete {
        return T3DirectHTTPResponse(
          status: status, statusText: statusText, headers: headers, body: decoded, url: "")
      }
      return nil
    }
    if let lengthText = headers["content-length"],
      let length = Int(lengthText.split(separator: ",").first?.trimmingCharacters(in: .whitespaces) ?? ""),
      length >= 0
    {
      guard body.count >= length else { return nil }
      if body.count > length {
        body = Data(body.prefix(length))
      }
      return T3DirectHTTPResponse(
        status: status, statusText: statusText, headers: headers, body: body, url: "")
    }
    if connectionClosed {
      return T3DirectHTTPResponse(
        status: status, statusText: statusText, headers: headers, body: body, url: "")
    }
    return nil
  }
}

private func t3ReadHTTPResponse(
  connection: T3NWConnection,
  method: String
) async throws -> T3DirectHTTPResponse {
  var data = Data()
  while true {
    let (chunk, complete) = try await connection.receive()
    if !chunk.isEmpty {
      data.append(chunk)
      if data.count > 256 * 1024 * 1024 {
        throw T3DirectTransportError.invalidResponse
      }
      if let parsed = t3ParseHTTPResponse(data, method: method, connectionClosed: false) {
        return parsed
      }
    }
    if complete {
      guard let parsed = t3ParseHTTPResponse(data, method: method, connectionClosed: true) else {
        throw T3DirectTransportError.invalidResponse
      }
      return parsed
    }
  }
}

enum T3DirectTransport {
  static func sendHTTP(_ request: T3DirectHTTPRequest) async throws -> T3DirectHTTPResponse {
    guard let url = URL(string: request.url),
      let scheme = url.scheme?.lowercased(),
      scheme == "https" || scheme == "http",
      url.host != nil
    else {
      throw T3DirectTransportError.invalidURL
    }
    let method = request.method.uppercased()
    guard !method.isEmpty, method.unicodeScalars.allSatisfy({ $0.value >= 0x41 && $0.value <= 0x5a })
    else {
      throw T3DirectTransportError.invalidRequest
    }
    for (name, value) in request.headers {
      guard !name.isEmpty, !name.contains("\r"), !name.contains("\n"), !value.contains("\r"),
        !value.contains("\n")
      else {
        throw T3DirectTransportError.invalidRequest
      }
    }

    let interface = try await t3Interface(for: request.route)
    if request.route.transport == "awdl" && interface == nil {
      throw T3DirectTransportError.unsupportedRoute(
        "The AWDL interface is unavailable on this device or network path.")
    }
    let endpoints = try t3Endpoints(for: request.route, url: url, interface: interface)
    let parameters = try t3DirectParameters(
      for: request.route,
      interface: interface,
      serverName: t3TLSName(for: url.host)
    )
    let connection = try await t3OpenAny(endpoints, parameters: parameters)
    defer { connection.cancel() }

    let path = url.path.isEmpty ? "/" : url.path
    let target = url.query.map { "\(path)?\($0)" } ?? path
    let defaultPort = scheme == "https" ? 443 : 80
    let hostHeader =
      url.port == nil || url.port == defaultPort ? url.host! : "\(url.host!):\(url.port!)"
    var headers = request.headers.reduce(into: [String: String]()) { result, entry in
      result[entry.key.lowercased()] = entry.value
    }
    headers["host"] = headers["host"] ?? hostHeader
    headers["connection"] = "close"
    headers["accept-encoding"] = headers["accept-encoding"] ?? "identity"
    if !request.body.isEmpty || method == "POST" || method == "PUT" || method == "PATCH" {
      headers["content-length"] = String(request.body.count)
    }
    let orderedNames = headers.keys.sorted()
    var wire = Data("\(method) \(target) HTTP/1.1\r\n".utf8)
    for name in orderedNames {
      guard let value = headers[name] else { continue }
      wire.append(Data("\(name): \(value)\r\n".utf8))
    }
    wire.append(Data("\r\n".utf8))
    wire.append(request.body)
    try await connection.sendChunks(wire)

    let parsed = try await t3ReadHTTPResponse(connection: connection, method: method)
    return T3DirectHTTPResponse(
      status: parsed.status,
      statusText: parsed.statusText,
      headers: parsed.headers,
      body: parsed.body,
      url: request.url
    )
  }
}

private struct T3WebSocketCandidate: @unchecked Sendable {
  let name: String
  let type: String
  let domain: String
  let endpoint: NWEndpoint
  let interface: NWInterface?
  let txt: [String: String]
}

private func t3ServiceDescription(_ endpoint: NWEndpoint) -> (String, String, String)? {
  guard case let .service(name, type, domain, _) = endpoint else { return nil }
  return (name, type, domain)
}

private func t3ServiceTransport(_ interface: NWInterface?) -> String {
  guard let interface else { return "lan" }
  if interface.name.lowercased().hasPrefix("awdl") || interface.type == .other
    && interface.name.lowercased().contains("awdl")
  {
    return "awdl"
  }
  if interface.type == .wiredEthernet {
    return "usb"
  }
  return "lan"
}

private func t3ResolveService(_ candidate: T3WebSocketCandidate) async -> T3ScannedDirectService? {
  let parameters = NWParameters.tcp
  parameters.includePeerToPeer = true
  if let interface = candidate.interface {
    parameters.requiredInterface = interface
  }
  let endpoint: NWEndpoint
  if let interface = candidate.interface {
    endpoint = .service(
      name: candidate.name,
      type: candidate.type,
      domain: candidate.domain,
      interface: interface
    )
  } else {
    endpoint = candidate.endpoint
  }
  do {
    let connection = try await T3NWConnection.open(
      endpoint: endpoint, parameters: parameters, timeout: 1.5)
    defer { connection.cancel() }
    guard case let .hostPort(host, port)? = connection.connection.currentPath?.remoteEndpoint,
      let cleanHost = t3CleanHost(t3HostString(host))
    else { return nil }
    let portNumber = Int(port.rawValue)
    guard portNumber > 0 else { return nil }
    let transport = t3ServiceTransport(candidate.interface)
    if transport == "awdl" {
      guard let interface = candidate.interface,
        t3IsAwdlInterface(interface.name),
        t3IsIPv6LinkLocal(cleanHost)
      else { return nil }
    }
    let advertisedHost =
      candidate.txt["host"].flatMap { t3CleanAdvertisedHost($0) } ?? cleanHost
    let connectAddress =
      transport == "awdl"
      ? "\(cleanHost)%\(candidate.interface?.name ?? "")"
      : cleanHost
    return T3ScannedDirectService(
      name: candidate.name,
      serviceType: candidate.type,
      serviceDomain: candidate.domain,
      serviceInterface: candidate.interface?.name ?? "",
      connectAddress: connectAddress,
      host: advertisedHost,
      port: portNumber,
      txt: candidate.txt,
      transport: transport
    )
  } catch {
    return nil
  }
}

enum T3DirectDiscovery {
  static func scan(timeout: TimeInterval = 1.8) async -> [T3ScannedDirectService] {
    let candidates = await browse(timeout: timeout)
    return await withTaskGroup(of: T3ScannedDirectService?.self) { group in
      for candidate in candidates {
        group.addTask { await t3ResolveService(candidate) }
      }
      var services: [T3ScannedDirectService] = []
      for await service in group {
        if let service {
          services.append(service)
        }
      }
      return services.sorted {
        ($0.name, $0.serviceInterface, $0.host) < ($1.name, $1.serviceInterface, $1.host)
      }
    }
  }

  private static func browse(timeout: TimeInterval) async -> [T3WebSocketCandidate] {
    await withCheckedContinuation { continuation in
      let queue = DispatchQueue(label: "com.t3tools.direct.bonjour")
      let parameters = NWParameters.tcp
      parameters.includePeerToPeer = true
      let browser = NWBrowser(
        for: .bonjourWithTXTRecord(type: "_t3code._tcp", domain: "local."),
        using: parameters
      )
      let state = T3BrowseState()

      browser.browseResultsChangedHandler = { results, _ in
        state.lock.withLock {
          guard !state.finished else { return }
          state.merge(results)
        }
      }
      browser.stateUpdateHandler = { update in
        if case .failed = update {
          let values = state.lock.withLock { () -> [T3WebSocketCandidate] in
            guard !state.finished else { return [] }
            state.finished = true
            return state.candidates
          }
          browser.cancel()
          continuation.resume(returning: values)
        }
      }
      browser.start(queue: queue)
      queue.asyncAfter(deadline: .now() + timeout) {
        let values = state.lock.withLock { () -> [T3WebSocketCandidate] in
          guard !state.finished else { return [] }
          state.finished = true
          return state.candidates
        }
        browser.cancel()
        continuation.resume(returning: values)
      }
    }
  }
}

private func t3MaskedFrame(opcode: UInt8, payload: Data) -> Data {
  var frame = Data()
  frame.append(0x80 | opcode)
  let length = payload.count
  if length < 126 {
    frame.append(0x80 | UInt8(length))
  } else if length <= 0xffff {
    frame.append(0x80 | 126)
    frame.append(UInt8((length >> 8) & 0xff))
    frame.append(UInt8(length & 0xff))
  } else {
    frame.append(0x80 | 127)
    let value = UInt64(length)
    for shift in stride(from: 56, through: 0, by: -8) {
      frame.append(UInt8((value >> UInt64(shift)) & 0xff))
    }
  }
  var mask = [UInt8](repeating: 0, count: 4)
  _ = SecRandomCopyBytes(kSecRandomDefault, 4, &mask)
  frame.append(contentsOf: mask)
  for (index, byte) in payload.enumerated() {
    frame.append(byte ^ mask[index % 4])
  }
  return frame
}

private func t3CloseCode(_ payload: Data) -> UInt16? {
  guard payload.count >= 2 else { return nil }
  let start = payload.startIndex
  return UInt16(payload[start]) << 8 | UInt16(payload[start + 1])
}

private func t3CloseReason(_ payload: Data) -> String {
  guard payload.count > 2 else { return "" }
  return String(data: Data(payload.dropFirst(2)), encoding: .utf8) ?? ""
}

private enum T3WebSocketFrame {
  case text(String)
  case data(Data)
  case ping(Data)
  case pong(Data)
  case close(code: UInt16?, reason: String)
}

private final class T3WebSocketFrameParser {
  private var buffer = Data()
  private var fragmentOpcode: UInt8?
  private var fragmented = Data()
  private let maxMessageSize = 16 * 1024 * 1024

  func append(_ data: Data) -> [T3WebSocketFrame] {
    buffer.append(data)
    var frames: [T3WebSocketFrame] = []
    while let frame = nextFrame() {
      frames.append(frame)
    }
    return frames
  }

  private func nextFrame() -> T3WebSocketFrame? {
    guard buffer.count >= 2 else { return nil }
    let first = buffer[buffer.startIndex]
    let second = buffer[buffer.index(after: buffer.startIndex)]
    let fin = first & 0x80 != 0
    let rsv = first & 0x70
    let opcode = first & 0x0f
    let masked = second & 0x80 != 0
    var length = UInt64(second & 0x7f)
    var offset = 2
    if rsv != 0 || masked {
      return nil
    }
    if length == 126 {
      guard buffer.count >= 4 else { return nil }
      length = UInt64(buffer[buffer.startIndex + 2]) << 8
        | UInt64(buffer[buffer.startIndex + 3])
      offset = 4
    } else if length == 127 {
      guard buffer.count >= 10 else { return nil }
      var value: UInt64 = 0
      for index in 0..<8 {
        value = (value << 8) | UInt64(buffer[buffer.startIndex + 2 + index])
      }
      length = value
      offset = 10
    }
    guard length <= UInt64(maxMessageSize) else { return nil }
    let total = offset + Int(length)
    guard buffer.count >= total else { return nil }
    let payloadStart = buffer.index(buffer.startIndex, offsetBy: offset)
    let payloadEnd = buffer.index(payloadStart, offsetBy: Int(length))
    let payload = Data(buffer[payloadStart..<payloadEnd])
    buffer = Data(buffer[payloadEnd...])

    switch opcode {
    case 0x8:
      guard fin && payload.count <= 125 else { return nil }
      return .close(code: t3CloseCode(payload), reason: t3CloseReason(payload))
    case 0x9:
      return fin && payload.count <= 125 ? .ping(payload) : nil
    case 0xa:
      return fin && payload.count <= 125 ? .pong(payload) : nil
    case 0x1, 0x2:
      guard fragmentOpcode == nil else { return nil }
      if fin {
        return opcode == 0x1 ? decodeText(payload) : .data(payload)
      }
      fragmentOpcode = opcode
      fragmented = payload
      return nil
    case 0x0:
      guard let fragmentOpcode else { return nil }
      guard fragmented.count + payload.count <= maxMessageSize else { return nil }
      fragmented.append(payload)
      if fin {
        let complete = fragmented
        fragmented = Data()
        self.fragmentOpcode = nil
        return fragmentOpcode == 0x1 ? decodeText(complete) : .data(complete)
      }
      return nil
    default:
      return nil
    }
  }

  private func decodeText(_ data: Data) -> T3WebSocketFrame? {
    guard let text = String(data: data, encoding: .utf8) else { return nil }
    return .text(text)
  }
}

private final class T3BrowseState: @unchecked Sendable {
  let lock = NSLock()
  var candidates: [T3WebSocketCandidate] = []
  var finished = false

  func merge(_ results: Set<NWBrowser.Result>) {
    candidates.removeAll()
    for result in results {
      collect(result)
    }
  }

  func collect(_ result: NWBrowser.Result) {
    guard let (name, type, domain) = t3ServiceDescription(result.endpoint) else { return }
    var txt: [String: String] = [:]
    if case let .bonjour(record) = result.metadata {
      txt = record.dictionary
    }
    let interfaces: [NWInterface?] =
      result.interfaces.isEmpty ? [nil] : result.interfaces.map { Optional($0) }
    for interface in interfaces {
      let candidate = T3WebSocketCandidate(
        name: name,
        type: type,
        domain: domain,
        endpoint: result.endpoint,
        interface: interface,
        txt: txt
      )
      let duplicate = candidates.contains {
        $0.name == candidate.name && $0.type == candidate.type
          && $0.domain == candidate.domain
          && $0.interface?.name == candidate.interface?.name
      }
      if !duplicate {
        candidates.append(candidate)
      }
    }
  }
}

final class T3DirectWebSocket: @unchecked Sendable {
  var onOpen: (() -> Void)?
  var onText: ((String) -> Void)?
  var onData: ((Data) -> Void)?
  var onError: ((String) -> Void)?
  var onClosed: (() -> Void)?

  private let url: URL
  private let headers: [String: String]
  private let route: T3DirectRoute
  private let queue = DispatchQueue(label: "com.t3tools.direct.websocket", qos: .userInitiated)
  private let sendQueue = DispatchQueue(label: "com.t3tools.direct.websocket-send")
  private let lock = NSLock()
  private var connection: T3NWConnection?
  private var closed = false
  private var opened = false
  private var closeSent = false
  private var readTask: Task<Void, Never>?
  private var closeDescription = ""
  private var peerCloseCode: UInt16?
  private var framesIn = 0
  private var framesOut = 0
  private var openedAt: Date?

  /// Why the socket ended, with frame and lifetime counts; the JS close event reports it.
  var closeDetail: String { lock.withLock { closeDescription } }

  /// The code the server sent in its close frame, if it sent one.
  var peerClose: Int? { lock.withLock { peerCloseCode.map(Int.init) } }

  init(url: String, headers: [String: String], route: T3DirectRoute) throws {
    guard let parsed = URL(string: url),
      let scheme = parsed.scheme?.lowercased(),
      scheme == "wss" || scheme == "ws",
      parsed.host != nil
    else {
      throw T3DirectTransportError.invalidURL
    }
    self.url = parsed
    self.headers = headers
    self.route = route
  }

  func start() {
    readTask = Task { [weak self] in
      guard let self else { return }
      do {
        let (parser, connection) = try await self.handshake()
        try await self.readLoop(parser: parser, connection: connection)
      } catch {
        self.fail(error.localizedDescription)
      }
    }
  }

  func send(text: String) async throws {
    try await sendFrame(t3MaskedFrame(opcode: 0x1, payload: Data(text.utf8)))
  }

  func send(data: Data) async throws {
    try await sendFrame(t3MaskedFrame(opcode: 0x2, payload: data))
  }

  /// Whether a frame queued now can still reach the server; the module reports a send on a closed
  /// socket back to JavaScript as rejected.
  var isWritable: Bool { lock.withLock { !closed } }

  func close() {
    let shouldClose = lock.withLock { () -> T3NWConnection? in
      guard !closed else { return nil }
      closed = true
      return connection
    }
    guard let shouldClose else { return }
    sendQueue.async { [weak self] in
      self?.sendCloseBestEffort(on: shouldClose)
    }
    queue.asyncAfter(deadline: .now() + 1) {
      shouldClose.cancel()
    }
    recordClose("client requested close")
    if let onClosed {
      onClosed()
    }
  }

  private func handshake() async throws -> (T3WebSocketFrameParser, T3NWConnection) {
    guard let host = url.host else { throw T3DirectTransportError.invalidURL }
    let defaultPort = url.scheme?.lowercased() == "wss" ? 443 : 80
    let port = url.port ?? defaultPort
    let interface = try await t3Interface(for: route)
    if route.transport == "awdl" && interface == nil {
      throw T3DirectTransportError.unsupportedRoute(
        "The AWDL interface is unavailable on this device or network path.")
    }
    let endpoints = try t3Endpoints(for: route, url: url, interface: interface)
    let parameters = try t3DirectParameters(
      for: route,
      interface: interface,
      serverName: t3TLSName(for: host)
    )
    let openedConnection = try await t3OpenAny(endpoints, parameters: parameters)
    lock.withLock {
      connection = openedConnection
    }
    guard !lock.withLock({ closed }) else {
      openedConnection.cancel()
      throw T3DirectTransportError.connectionClosed
    }

    var keyBytes = [UInt8](repeating: 0, count: 16)
    _ = SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes)
    let key = Data(keyBytes).base64EncodedString()
    let path = url.path.isEmpty ? "/" : url.path
    let target = url.query.map { "\(path)?\($0)" } ?? path
    let hostHeader = port == defaultPort ? host : "\(host):\(port)"
    var requestHeaders = headers.reduce(into: [String: String]()) { result, entry in
      let lower = entry.key.lowercased()
      if !["host", "connection", "upgrade", "sec-websocket-key", "sec-websocket-version"]
        .contains(lower)
      {
        result[entry.key] = entry.value
      }
    }
    requestHeaders["Host"] = hostHeader
    requestHeaders["Upgrade"] = "websocket"
    requestHeaders["Connection"] = "Upgrade"
    requestHeaders["Sec-WebSocket-Key"] = key
    requestHeaders["Sec-WebSocket-Version"] = "13"
    var wire = Data("GET \(target) HTTP/1.1\r\n".utf8)
    for name in requestHeaders.keys.sorted() {
      guard let value = requestHeaders[name] else { continue }
      wire.append(Data("\(name): \(value)\r\n".utf8))
    }
    wire.append(Data("\r\n".utf8))
    try await openedConnection.sendChunks(wire)

    var response = Data()
    var headerEnd: Range<Data.Index>?
    while headerEnd == nil {
      let (chunk, complete) = try await openedConnection.receive()
      response.append(chunk)
      guard response.count <= 64 * 1024 else {
        throw T3DirectTransportError.webSocketProtocol("WebSocket handshake response is too large.")
      }
      headerEnd = t3HeaderEnd(in: response)
      if complete && headerEnd == nil {
        throw T3DirectTransportError.connectionClosed
      }
    }
    guard let headerEnd else { throw T3DirectTransportError.connectionClosed }
    let headerData = Data(response[..<headerEnd.lowerBound])
    guard let headers = t3ParseHeaders(headerData),
      headers["upgrade"]?.lowercased() == "websocket",
      headers["connection"]?.lowercased().split(separator: ",").contains(where: {
        $0.trimmingCharacters(in: .whitespaces) == "upgrade"
      }) == true
    else {
      throw T3DirectTransportError.webSocketRejected
    }
    let expectedAccept = Data(
      Insecure.SHA1.hash(data: Data((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))
    ).base64EncodedString()
    guard headers["sec-websocket-accept"] == expectedAccept else {
      throw T3DirectTransportError.webSocketRejected
    }
    let extra = Data(response[headerEnd.upperBound...])
    let shouldOpen = lock.withLock { () -> Bool in
      guard !closed else { return false }
      opened = true
      openedAt = Date()
      return true
    }
    guard shouldOpen else { throw T3DirectTransportError.connectionClosed }
    onOpen?()
    let parser = T3WebSocketFrameParser()
    if !extra.isEmpty {
      let frames = parser.append(extra)
      try await handle(frames: frames, connection: openedConnection)
    }
    return (parser, openedConnection)
  }

  private func readLoop(
    parser: T3WebSocketFrameParser,
    connection: T3NWConnection
  ) async throws {
    while !lock.withLock({ closed }) {
      let (chunk, complete) = try await connection.receive()
      if !chunk.isEmpty {
        let frames = parser.append(chunk)
        try await handle(frames: frames, connection: connection)
      }
      if complete {
        break
      }
    }
    if !lock.withLock({ closed }) {
      recordClose("server ended the stream without a close frame")
      finish(error: nil)
    }
  }

  private func handle(
    frames: [T3WebSocketFrame],
    connection: T3NWConnection
  ) async throws {
    for frame in frames {
      lock.withLock { framesIn += 1 }
      switch frame {
      case .text(let text):
        onText?(text)
      case .data(let bytes):
        onData?(bytes)
      case .ping(let payload):
        try await sendRaw(t3MaskedFrame(opcode: 0xa, payload: payload), on: connection)
      case .pong:
        break
      case .close(let code, let reason):
        lock.withLock { peerCloseCode = code }
        let detail = code.map { "server sent close frame code=\($0)" } ?? "server sent a close frame"
        recordClose(reason.isEmpty ? detail : "\(detail) reason=\(reason)")
        sendCloseBestEffort(on: connection)
        finish(error: nil)
        return
      }
    }
  }

  private func sendFrame(_ frame: Data) async throws {
    guard let connection = lock.withLock({ self.connection }), !lock.withLock({ closed }) else {
      throw T3DirectTransportError.connectionClosed
    }
    try await sendRaw(frame, on: connection)
  }

  private func sendRaw(_ frame: Data, on connection: T3NWConnection) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
      sendQueue.async {
        connection.connection.send(content: frame, completion: .contentProcessed { error in
          if let error {
            continuation.resume(throwing: error)
          } else {
            self.lock.withLock { self.framesOut += 1 }
            continuation.resume()
          }
        })
      }
    }
  }

  private func sendCloseBestEffort(on connection: T3NWConnection) {
    let shouldSend = lock.withLock { () -> Bool in
      guard !closeSent else { return false }
      closeSent = true
      return true
    }
    guard shouldSend else { return }
    var code = UInt16(1000).bigEndian
    let payload = Data(bytes: &code, count: 2)
    let frame = t3MaskedFrame(opcode: 0x8, payload: payload)
    sendQueue.async {
      connection.connection.send(content: frame, completion: .contentProcessed { _ in
        connection.cancel()
      })
    }
  }

  private func fail(_ message: String) {
    finish(error: message)
  }

  private func recordClose(_ reason: String) {
    lock.withLock {
      guard closeDescription.isEmpty else { return }
      let lifetime = openedAt.map { "\(Int(Date().timeIntervalSince($0) * 1000))ms" } ?? "never upgraded"
      closeDescription = "\(reason) | \(framesIn) in, \(framesOut) out | \(lifetime)"
    }
  }

  private func finish(error: String?) {
    recordClose(error.map { "transport error: \($0)" } ?? "closed without an error")
    let state = lock.withLock { () -> (T3NWConnection?, Bool) in
      guard !closed else { return (nil, false) }
      closed = true
      let current = connection
      return (current, true)
    }
    guard state.1 else { return }
    if let error {
      onError?(error)
    }
    onClosed?()
    state.0?.cancel()
  }
}
