import Foundation
import Security

/// The worker's current authenticated egress relay session, shared with the VMs it starts.
///
/// Every VM gets its own relay connection, authenticated with the worker's session token. Tokens are
/// short-lived, so when the worker renews its session each VM is moved to a new connection, and when
/// the worker loses its session every VM is cut off until it has one again.
final class WorkerRelaySession: @unchecked Sendable {
    struct Credentials: Sendable {
        let endpoint: String
        let sessionToken: String
        let expiresAt: Date
        let trustAnchors: [SecCertificate]?
        let timeoutSeconds: Int
        let expectedNodeId: String?

        init(
            endpoint: String,
            sessionToken: String,
            expiresAt: Date,
            trustAnchors: [SecCertificate]?,
            timeoutSeconds: Int,
            expectedNodeId: String? = nil
        ) {
            self.endpoint = endpoint
            self.sessionToken = sessionToken
            self.expiresAt = expiresAt
            self.trustAnchors = trustAnchors
            self.timeoutSeconds = timeoutSeconds
            self.expectedNodeId = expectedNodeId
        }
    }

    typealias Connector = @Sendable (Credentials) throws -> any EgressRelayTransport

    private struct WeakTransport { weak var value: VMRelayTransport? }

    private let connector: Connector
    private let retryDelay: TimeInterval
    private let lock = NSLock()
    /// Serial, so only one VM at a time holds both its old and new connection. The relay allows four
    /// sessions per node: the worker's, one for each of two VMs, and one spare for the swap.
    private let renewalQueue = DispatchQueue(label: "com.mac-runner.worker-relay-renewal", qos: .userInitiated)
    private var credentials: Credentials?
    /// Changes with every `update` and `clear`, so a slow connection attempt cannot revive an old session.
    private var generation = 0
    private var transports: [WeakTransport] = []

    /// - Parameter retryDelay: First wait after a failed renewal. It doubles each time, up to 30 seconds.
    init(connector: @escaping Connector = WorkerRelaySession.connectAuthenticated, retryDelay: TimeInterval = 1) {
        self.connector = connector
        self.retryDelay = retryDelay
    }

    private static func connectAuthenticated(_ credentials: Credentials) throws -> any EgressRelayTransport {
        let client = DittoEgressRelayClient(endpoint: credentials.endpoint, tlsTrustAnchors: credentials.trustAnchors)
        do {
            let authResult = try client.connectAndAuthenticate(
                sessionToken: credentials.sessionToken,
                timeoutSeconds: credentials.timeoutSeconds
            )
            if let expectedNodeId = credentials.expectedNodeId, authResult.nodeId != expectedNodeId {
                throw EgressRelayError.authenticationFailed(
                    "Relay authenticated nodeId '\(authResult.nodeId)' instead of expected '\(expectedNodeId)'"
                )
            }
            guard authResult.expiresAt > 0,
                  Date(timeIntervalSince1970: TimeInterval(authResult.expiresAt)) > Date() else {
                throw EgressRelayError.authenticationFailed(
                    "Relay returned an already-expired egress session (expiresAt=\(authResult.expiresAt))"
                )
            }
            return client
        } catch {
            client.disconnect()
            throw error
        }
    }

    var isActive: Bool { (try? current()) != nil }

    /// Opens an authenticated connection for one VM, or throws when the worker has no valid session.
    func openTransport() throws -> any EgressRelayTransport {
        // Sessions last minutes, so one renewal can overlap with connecting, but not several.
        for _ in 0..<3 {
            let (credentials, generation) = try current()
            let connection = try connector(credentials)
            let transport = VMRelayTransport(endpoint: credentials.endpoint)
            if attach(connection, to: transport, generation: generation, isNew: true) { return transport }
        }
        throw EgressRelayError.relayDisconnected("the worker session kept changing")
    }

    /// Adopts a new session and moves running VMs to it in the background.
    func update(_ newCredentials: Credentials) {
        let (generation, attached) = lock.withLock {
            credentials = newCredentials
            self.generation += 1
            transports.removeAll { $0.value == nil }
            return (self.generation, transports.compactMap(\.value))
        }
        for transport in attached {
            renewalQueue.async { [weak self, weak transport] in
                self?.renew(transport, with: newCredentials, generation: generation, retryAfter: self?.retryDelay ?? 1)
            }
        }
    }

    /// Drops the session and disconnects every VM. They reconnect after the next `update`.
    func clear() {
        let attached = lock.withLock {
            credentials = nil
            generation += 1
            return transports.compactMap(\.value)
        }
        for transport in attached { transport.replaceConnection(with: nil) }
    }

    private func current() throws -> (Credentials, Int) {
        try lock.withLock {
            guard let credentials, credentials.expiresAt > Date() else {
                throw EgressRelayError.relayDisconnected("no authenticated worker session")
            }
            return (credentials, generation)
        }
    }

    /// Keeps trying until it succeeds, the session changes or expires, or the VM stops. Meanwhile the
    /// old connection stays in use, and the relay ends it when its own token expires.
    private func renew(
        _ transport: VMRelayTransport?,
        with credentials: Credentials,
        generation: Int,
        retryAfter delay: TimeInterval
    ) {
        guard let transport, !transport.isClosed, credentials.expiresAt > Date(),
              lock.withLock({ self.generation == generation }) else { return }
        if let connection = try? connector(credentials) {
            attach(connection, to: transport, generation: generation, isNew: false)
            return
        }
        renewalQueue.asyncAfter(deadline: .now() + delay) { [weak self, weak transport] in
            self?.renew(transport, with: credentials, generation: generation, retryAfter: min(delay * 2, 30))
        }
    }

    /// Returns `false`, and closes `connection`, if the session changed while it was being opened.
    @discardableResult
    private func attach(
        _ connection: any EgressRelayTransport,
        to transport: VMRelayTransport,
        generation: Int,
        isNew: Bool
    ) -> Bool {
        let attached = lock.withLock {
            guard self.generation == generation else { return false }
            if isNew { transports.append(WeakTransport(value: transport)) }
            transport.replaceConnection(with: connection)
            return true
        }
        if !attached { connection.disconnect() }
        return attached
    }
}

/// One VM's relay connection. The connection underneath is replaced on renewal.
private final class VMRelayTransport: EgressRelayTransport, @unchecked Sendable {
    let endpoint: String
    private let lock = NSLock()
    private var connection: (any EgressRelayTransport)?
    private var closed = false

    init(endpoint: String) { self.endpoint = endpoint }

    var isClosed: Bool { lock.withLock { closed } }
    var isConnected: Bool { lock.withLock { connection }?.isConnected == true }

    func sendFrame(_ frame: Data) throws {
        guard let connection = lock.withLock({ connection }) else { throw EgressRelayError.relayDisconnected(endpoint) }
        try connection.sendFrame(frame)
    }

    func receiveFrame() -> Data? { lock.withLock { connection }?.receiveFrame() }

    /// Called when the VM stops. A renewal that is still running cannot reopen it.
    func disconnect() {
        let previous = lock.withLock {
            closed = true
            defer { connection = nil }
            return connection
        }
        previous?.disconnect()
    }

    func replaceConnection(with newConnection: (any EgressRelayTransport)?) {
        let previous = lock.withLock {
            guard !closed else { return newConnection }
            defer { connection = newConnection }
            return connection
        }
        previous?.disconnect()
    }
}
