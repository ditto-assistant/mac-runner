import CryptoKit
import Foundation
import Security

/// A heartbeat to the SN118 platform, signed by the node's attestation key.
///
/// The node id and hotkey are public, so the signature is what proves the sender. The server
/// refuses a sequence that is stale or not higher than the last one.
struct SN118Heartbeat: Encodable, Equatable {
    var nodeId: String
    var minerHotkey: String
    var availableVmSlots: Int
    var maxVmSlots: Int
    var paused = false
    var draining = false
    var unscheduledRestart = false
    /// Unix time in milliseconds, increased by the sender when the clock does not move.
    var sequence: Int64
    var signatureBase64 = ""

    enum CodingKeys: String, CodingKey {
        case nodeId = "node_id"
        case minerHotkey = "miner_hotkey"
        case availableVmSlots = "available_vm_slots"
        case maxVmSlots = "max_vm_slots"
        case paused
        case draining
        case unscheduledRestart = "unscheduled_restart"
        case sequence
        case signatureBase64 = "signature_base64"
    }

    /// Exactly what the platform rebuilds in `heartbeat_signing_bytes`. The first line keeps this
    /// signature from ever standing in for an attestation or a lease receipt.
    var signingData: Data {
        Data([
            "mac-runner:sn118-heartbeat:v1",
            "node_id=\(nodeId)",
            "miner_hotkey=\(minerHotkey)",
            "sequence=\(sequence)",
            "available_vm_slots=\(availableVmSlots)",
            "max_vm_slots=\(maxVmSlots)",
            "paused=\(paused ? 1 : 0)",
            "draining=\(draining ? 1 : 0)",
            "unscheduled_restart=\(unscheduledRestart ? 1 : 0)",
            "challenge=",
            "attestation_sha256="
        ].joined(separator: "\n").utf8)
    }
}

/// Lists this Mac on SN118 and keeps it listed. Sends only public node facts and signatures:
/// it never holds the Ditto API token. Replies are untrusted, so it follows no redirect, reads a
/// bounded reply in bounded time, and signs only a well-formed challenge.
actor SN118NodeClient {
    static let defaultBaseURL = URL(string: "https://api.dittobench.ai")!
    static let maxReplyBytes = 64 * 1024
    private static let maxSequence = (Int64(1) << 53) - 1

    private final class ConnectionPolicy: NSObject, URLSessionTaskDelegate, Sendable {
        private let trustAnchors: [SecCertificate]?

        init(trustAnchors: [SecCertificate]?) { self.trustAnchors = trustAnchors }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping @Sendable (URLRequest?) -> Void
        ) {
            completionHandler(nil)
        }

        func urlSession(
            _ session: URLSession,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            evaluateChallenge(challenge, completionHandler: completionHandler)
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            evaluateChallenge(challenge, completionHandler: completionHandler)
        }

        private func evaluateChallenge(
            _ challenge: URLAuthenticationChallenge,
            completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            guard let trustAnchors else {
                completionHandler(.performDefaultHandling, nil)
                return
            }
            guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
                  let trust = challenge.protectionSpace.serverTrust,
                  SystemTrust.evaluate(trust, onlyTrusting: trustAnchors) else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            completionHandler(.useCredential, URLCredential(trust: trust))
        }
    }

    private struct ChallengeRequest: Encodable {
        var miner_hotkey: String
    }

    private struct ChallengeResponse: Decodable {
        var challenge: String
    }

    private struct Capabilities: Encodable {
        var chip_model: String
        var hardware_model: String
        var unified_memory_bytes: UInt64
        var total_physical_cores: Int
        var max_vm_slots: Int
        var available_vm_slots: Int
    }

    private struct RegisterRequest: Encodable {
        var miner_hotkey: String
        var challenge: String
        var source = "standalone_miner"
        var attestation_report: AttestationReport
        var capabilities: Capabilities
    }

    private let baseURL: URL
    private let hotkey: String
    private let attestationService: HardwareAttestationService
    private let allowPlaintextLoopback: Bool
    private let connectionPolicy: ConnectionPolicy
    private let session: URLSession
    private var lastSequence: Int64 = 0
    private(set) var isRegistered = false

    static func makeSessionConfiguration(timeout: TimeInterval, trustAnchors: [SecCertificate]?) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
        if trustAnchors != nil {
            // In public_pool mode, ignore host-configured system proxies so an untrusted operator
            // cannot redirect SN118 challenge/registration traffic through a local proxy.
            configuration.connectionProxyDictionary = [:]
        }
        return configuration
    }

    init(
        baseURL: URL = SN118NodeClient.defaultBaseURL,
        hotkey: String,
        attestationService: HardwareAttestationService,
        timeout: TimeInterval = 15,
        trustAnchors: [SecCertificate]? = nil,
        allowPlaintextLoopback: Bool? = nil
    ) {
        self.baseURL = baseURL
        self.hotkey = hotkey
        self.attestationService = attestationService
        self.allowPlaintextLoopback = allowPlaintextLoopback ?? (trustAnchors == nil)
        let policy = ConnectionPolicy(trustAnchors: trustAnchors)
        self.connectionPolicy = policy
        let configuration = Self.makeSessionConfiguration(timeout: timeout, trustAnchors: trustAnchors)
        session = URLSession(configuration: configuration, delegate: policy, delegateQueue: nil)
    }

    deinit {
        session.invalidateAndCancel()
    }

    /// SS58 hotkeys are base58, so this also keeps line breaks out of the signed message.
    static func isValidHotkey(_ value: String) -> Bool {
        value.range(of: #"\A[1-9A-HJ-NP-Za-km-z]{40,60}\z"#, options: .regularExpression) != nil
    }

    static func isValidChallenge(_ value: String) -> Bool {
        value.range(of: #"\A[0-9a-f]{64}\z"#, options: .regularExpression) != nil
    }

    func register(
        capabilities: HostCapabilities,
        availableSlots: Int,
        maxSlots: Int,
        attest: @Sendable (_ challenge: String) async throws -> AttestationReport
    ) async throws {
        guard Self.isValidHotkey(hotkey) else {
            throw WorkerDaemonError.driverError("SN118 hotkey must be a valid SS58 base58 address")
        }
        let issued = try await post("challenge", ChallengeRequest(miner_hotkey: hotkey))
        let challenge = try JSONDecoder().decode(ChallengeResponse.self, from: issued).challenge
        guard Self.isValidChallenge(challenge) else {
            throw WorkerDaemonError.decodingError(path: "challenge", detail: "SN118 sent a malformed challenge")
        }
        // Building the report takes a while, so do not start it for a worker that is stopping.
        try Task.checkCancellation()
        _ = try await post("register", RegisterRequest(
            miner_hotkey: hotkey,
            challenge: challenge,
            attestation_report: try await attest(challenge),
            capabilities: Capabilities(
                chip_model: capabilities.chipModel,
                hardware_model: capabilities.hardwareModel,
                unified_memory_bytes: capabilities.unifiedMemoryBytes,
                total_physical_cores: capabilities.totalPhysicalCores,
                max_vm_slots: maxSlots,
                available_vm_slots: max(0, min(availableSlots, maxSlots))
            )
        ))
        isRegistered = true
    }

    func heartbeat(availableSlots: Int, maxSlots: Int, draining: Bool = false) async throws {
        let beat = try signedHeartbeat(availableSlots: availableSlots, maxSlots: maxSlots, draining: draining)
        do {
            _ = try await post("heartbeat", beat)
        } catch let error as WorkerDaemonError {
            if case .httpError(404, _, _, _) = error { isRegistered = false }
            // Refused as not current: this clock was wrong, so do not count up from it.
            if case .httpError(403, _, _, _) = error { lastSequence = 0 }
            throw error
        }
    }

    func signedHeartbeat(
        availableSlots: Int,
        maxSlots: Int,
        draining: Bool = false,
        now: Date = Date()
    ) throws -> SN118Heartbeat {
        guard Self.isValidHotkey(hotkey) else {
            throw WorkerDaemonError.driverError("SN118 hotkey must be a valid SS58 base58 address")
        }
        let clock = Int64(min(max(now.timeIntervalSince1970 * 1000, 1), Double(Self.maxSequence)))
        lastSequence = min(max(lastSequence + 1, clock), Self.maxSequence)
        var beat = SN118Heartbeat(
            nodeId: try attestationService.nodeID(),
            minerHotkey: hotkey,
            availableVmSlots: draining ? 0 : max(0, min(availableSlots, maxSlots)),
            maxVmSlots: maxSlots,
            draining: draining,
            sequence: lastSequence
        )
        beat.signatureBase64 = try attestationService.sign(data: beat.signingData)
        return beat
    }

    private func post(_ action: String, _ body: some Encodable) async throws -> Data {
        let path = "/api/v1/mac-compute/\(action)"
        let scheme = baseURL.scheme?.lowercased()
        let host = baseURL.host?.lowercased() ?? ""
        let isLoopback = allowPlaintextLoopback && ["127.0.0.1", "::1", "[::1]", "localhost"].contains(host)
        guard scheme == "https" || (scheme == "http" && isLoopback),
              let url = URL(string: path, relativeTo: baseURL) else {
            throw WorkerDaemonError.invalidBackendURL("SN118 address must use https")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        request.httpBody = try encoder.encode(body)
        let (bytes, response) = try await session.bytes(for: request, delegate: connectionPolicy)
        var data = Data()
        for try await byte in bytes {
            guard data.count < Self.maxReplyBytes else {
                bytes.task.cancel()
                throw WorkerDaemonError.decodingError(path: path, detail: "SN118 reply is too large")
            }
            data.append(byte)
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200...299).contains(status) else {
            throw WorkerDaemonError.httpError(
                statusCode: status,
                path: path,
                message: String(decoding: data.prefix(200), as: UTF8.self).filter { !$0.isNewline }
            )
        }
        return data
    }
}
