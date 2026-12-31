import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Worker Policy, Driver & Ready Status Contracts

/// Access policy for an enrolled Mac Compute worker node (`owner_only` default).
enum WorkerAccessPolicy: String, Codable, Sendable, Equatable, CaseIterable {
    case ownerOnly = "owner_only"
    case publicPool = "public_pool"

    init?(cliValue: String) {
        let normalized = cliValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.init(rawValue: normalized)
    }
}

/// Execution driver selected for `mac-runner worker`.
enum WorkerDriverMode: String, Codable, Sendable, Equatable, CaseIterable {
    case virtualization = "virtualization"
    case sandboxedWorkspace = "sandboxed-workspace"

    init?(cliValue: String) {
        let normalized = cliValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.init(rawValue: normalized)
    }
}

/// Deterministic readiness snapshot emitted to `--ready-file` (and stdout in `--self-test-relay`)
/// once the worker has enrolled and authenticated with the Ditto Egress Relay.
struct WorkerReadyStatus: Codable, Sendable, Equatable {
    var nodeId: String
    var accessPolicy: String
    var egressPolicy: String
    var relayConnected: Bool
    var relayEgressIp: String?
    var sandboxed: Bool
    var desktopEnabled: Bool
    var desktopTunnelPort: UInt16?
    var pid: Int32

    init(
        nodeId: String,
        accessPolicy: String,
        egressPolicy: String,
        relayConnected: Bool,
        relayEgressIp: String?,
        sandboxed: Bool,
        desktopEnabled: Bool = false,
        desktopTunnelPort: UInt16? = nil,
        pid: Int32
    ) {
        self.nodeId = nodeId
        self.accessPolicy = accessPolicy
        self.egressPolicy = egressPolicy
        self.relayConnected = relayConnected
        self.relayEgressIp = relayEgressIp
        self.sandboxed = sandboxed
        self.desktopEnabled = desktopEnabled
        self.desktopTunnelPort = desktopTunnelPort
        self.pid = pid
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        nodeId = try c.decode(String.self, forKey: .nodeId)
        accessPolicy = try c.decode(String.self, forKey: .accessPolicy)
        egressPolicy = try c.decode(String.self, forKey: .egressPolicy)
        relayConnected = try c.decode(Bool.self, forKey: .relayConnected)
        relayEgressIp = try c.decodeIfPresent(String.self, forKey: .relayEgressIp)
        sandboxed = try c.decode(Bool.self, forKey: .sandboxed)
        desktopEnabled = try c.decodeIfPresent(Bool.self, forKey: .desktopEnabled) ?? false
        desktopTunnelPort = try c.decodeIfPresent(UInt16.self, forKey: .desktopTunnelPort)
        pid = try c.decode(Int32.self, forKey: .pid)
    }
}

/// Runtime configuration for `WorkerDaemon`.
/// Explicitly redacts `apiToken` from string interpolation to prevent accidental log leakage.
struct WorkerDaemonConfig: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    var backendURL: URL
    var apiToken: String
    var accessPolicy: WorkerAccessPolicy
    var egressPolicy: EgressPolicy
    var driver: WorkerDriverMode
    var sandbox: Bool
    var sandboxProfilePath: String?
    var leaseRoot: String
    var pollIntervalMs: Int
    var heartbeatIntervalSec: Int
    var maxSlots: Int
    var operatorConsent: MacComputeConsentInput?
    var allowDevAttestation: Bool
    var selfTestRelay: Bool
    var readyFilePath: String?
    var relayTimeoutSeconds: Int
    var relayTLSCACertPath: String?
    var attestationStorageDirectory: URL?
    var enableDesktop: Bool
    var desktopTunnelPort: UInt16
    var vmBaseImagePath: String?
    var vmHardwareModelPath: String?
    var vmAuxStoragePath: String?
    /// Lists this Mac on SN118 under this hotkey. `nil` keeps it off the subnet.
    var sn118Hotkey: String?
    var sn118BaseURL: URL

    init(
        backendURL: URL,
        apiToken: String,
        accessPolicy: WorkerAccessPolicy = .ownerOnly,
        egressPolicy: EgressPolicy = .dittoRelay,
        driver: WorkerDriverMode = .virtualization,
        sandbox: Bool = false,
        sandboxProfilePath: String? = nil,
        leaseRoot: String = WorkerSandboxConfig.defaultLeaseDataRoot,
        pollIntervalMs: Int = 500,
        heartbeatIntervalSec: Int = 30,
        maxSlots: Int = 2,
        operatorConsent: MacComputeConsentInput? = nil,
        allowDevAttestation: Bool = false,
        selfTestRelay: Bool = false,
        readyFilePath: String? = nil,
        relayTimeoutSeconds: Int = 5,
        relayTLSCACertPath: String? = nil,
        attestationStorageDirectory: URL? = nil,
        enableDesktop: Bool = false,
        desktopTunnelPort: UInt16 = 0,
        vmBaseImagePath: String? = nil,
        vmHardwareModelPath: String? = nil,
        vmAuxStoragePath: String? = nil,
        sn118Hotkey: String? = nil,
        sn118BaseURL: URL = SN118NodeClient.defaultBaseURL
    ) {
        self.sn118Hotkey = sn118Hotkey
        self.sn118BaseURL = sn118BaseURL
        self.backendURL = backendURL
        self.apiToken = apiToken
        self.accessPolicy = accessPolicy
        self.egressPolicy = egressPolicy
        self.driver = driver
        self.sandbox = sandbox
        self.sandboxProfilePath = sandboxProfilePath
        self.leaseRoot = leaseRoot
        self.pollIntervalMs = max(25, pollIntervalMs)
        self.heartbeatIntervalSec = max(1, heartbeatIntervalSec)
        self.maxSlots = max(1, min(maxSlots, MacOSVMConstants.maxConcurrentMacOSVMs))
        self.operatorConsent = operatorConsent
        self.allowDevAttestation = allowDevAttestation
        self.selfTestRelay = selfTestRelay
        self.readyFilePath = readyFilePath
        self.relayTimeoutSeconds = max(1, relayTimeoutSeconds)
        self.relayTLSCACertPath = relayTLSCACertPath
        self.attestationStorageDirectory = attestationStorageDirectory
        self.enableDesktop = enableDesktop
        self.desktopTunnelPort = desktopTunnelPort
        self.vmBaseImagePath = vmBaseImagePath
        self.vmHardwareModelPath = vmHardwareModelPath
        self.vmAuxStoragePath = vmAuxStoragePath
    }

    var description: String {
        "WorkerDaemonConfig(backendURL: \(backendURL.absoluteString), apiToken: <redacted>, accessPolicy: \(accessPolicy.rawValue), egressPolicy: \(egressPolicy.rawValue), driver: \(driver.rawValue), sandbox: \(sandbox), enableDesktop: \(enableDesktop), leaseRoot: \(leaseRoot), maxSlots: \(maxSlots))"
    }

    var debugDescription: String { description }
}

/// Errors thrown by `WorkerDaemon`, `MacComputeBackendClient`, or lease executors.
enum WorkerDaemonError: LocalizedError, Equatable {
    case invalidBackendURL(String)
    case missingAPIToken
    case operatorConsentRequired(String)
    case httpError(statusCode: Int, path: String, message: String, retryAfterSeconds: TimeInterval? = nil)
    case decodingError(path: String, detail: String)
    case egressSessionUnavailable(String)
    case relayHandshakeFailed(String)
    case workspaceJailViolation(String)
    case invalidLeaseID(String)
    case invalidJobPayload(String)
    case driverError(String)

    var errorDescription: String? {
        switch self {
        case .invalidBackendURL(let msg):
            return "Invalid backend URL: \(msg)"
        case .missingAPIToken:
            return "DITTO_API_TOKEN environment variable is required and must be non-empty"
        case .operatorConsentRequired(let reason):
            return "Operator consent required before enrollment: \(reason)"
        case .httpError(let statusCode, let path, let message, _):
            return "Backend HTTP \(statusCode) on \(path): \(message)"
        case .decodingError(let path, let detail):
            return "Failed to decode backend response from \(path): \(detail)"
        case .egressSessionUnavailable(let reason):
            return "Ditto Egress Relay session unavailable (fail-closed): \(reason)"
        case .relayHandshakeFailed(let reason):
            return "Ditto Egress Relay handshake failed (fail-closed): \(reason)"
        case .workspaceJailViolation(let reason):
            return "Workspace jail violation: \(reason)"
        case .invalidLeaseID(let id):
            return "Invalid lease ID '\(id)'"
        case .invalidJobPayload(let reason):
            return "Invalid job payload: \(reason)"
        case .driverError(let reason):
            return "Worker driver error: \(reason)"
        }
    }
}

// MARK: - Backend HTTP Wire Contracts (`/api/v5/mac-compute/*`)

struct MacComputeChallengeResponse: Codable, Sendable, Equatable {
    var challenge: String
    var expiresAt: String
    var ttlSeconds: Int?
}

struct MacComputeConsentInput: Codable, Sendable, Equatable {
    static let currentConsentVersion = "mac-compute-v1"
    static let requiredRiskIDs = [
        "separate_sidecar_bsl",
        "isolated_vm_workloads",
        "managed_sn118_gamma_credits",
        "hardware_power_beta_risks"
    ]

    var consentVersion: String
    var acknowledgedAt: String
    var acknowledgedRiskIds: [String]

    var isComplete: Bool {
        guard consentVersion == Self.currentConsentVersion,
              !acknowledgedAt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return false
        }
        let acknowledged = Set(acknowledgedRiskIds)
        return Self.requiredRiskIDs.allSatisfy { acknowledged.contains($0) }
    }

    static func standard(at date: Date = Date()) -> MacComputeConsentInput {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return MacComputeConsentInput(
            consentVersion: currentConsentVersion,
            acknowledgedAt: formatter.string(from: date),
            acknowledgedRiskIds: requiredRiskIDs
        )
    }
}

struct MacComputeHardwareInfo: Codable, Sendable, Equatable {
    var chipModel: String
    var hardwareModel: String
    var unifiedMemoryBytes: Int64
    var totalPhysicalCores: Int32
    var maxVmSlots: Int
    var activeVmSlots: Int
    var availableVmSlots: Int

    static func from(
        capabilities: HostCapabilities,
        maxSlots: Int,
        activeSlots: Int
    ) -> MacComputeHardwareInfo {
        let clampedActive = max(0, min(activeSlots, maxSlots))
        return MacComputeHardwareInfo(
            chipModel: capabilities.chipModel,
            hardwareModel: capabilities.hardwareModel,
            unifiedMemoryBytes: Int64(min(capabilities.unifiedMemoryBytes, UInt64(Int64.max))),
            totalPhysicalCores: Int32(capabilities.totalPhysicalCores),
            maxVmSlots: maxSlots,
            activeVmSlots: clampedActive,
            availableVmSlots: max(0, maxSlots - clampedActive)
        )
    }
}

struct MacComputeEnrollRequest: Codable, Sendable, Equatable {
    var challenge: String
    var accessPolicy: String
    var egressPolicy: String
    var userspaceNetworkIsolated: Bool
    var egressRelayEnforced: Bool
    var seatbeltSandboxActive: Bool
    var unprivilegedWorkerUser: Bool
    var consent: MacComputeConsentInput
    var hardware: MacComputeHardwareInfo
    var attestation: AttestationReport
}

struct MacComputeNodeView: Codable, Sendable, Equatable {
    var id: String
    var status: String?
    var accessPolicy: String?
    var egressPolicy: String?
    var tier2Eligible: Bool?
    /// Account that enrolled this node, as the backend knows it.
    var ownerUserId: String?
}

struct MacComputeEnrollResponse: Codable, Sendable, Equatable {
    var node: MacComputeNodeView
}

struct MacComputeEgressSessionResponse: Codable, Sendable, Equatable {
    var nodeId: String
    var relayEndpoint: String
    var sessionToken: String
    var expiresAt: String
    var ttlSeconds: Int?
    var blockedCidrs: [String]?
    var blockedPorts: [Int]?

    func parsedExpiryDate(now: Date = Date()) -> Date {
        let frac = ISO8601DateFormatter()
        frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let parsed = frac.date(from: expiresAt) {
            return parsed
        }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        if let parsed = plain.date(from: expiresAt) {
            return parsed
        }
        if let epoch = Double(expiresAt), epoch > 0 {
            return Date(timeIntervalSince1970: epoch)
        }
        let ttl = max(60, ttlSeconds ?? 900)
        return now.addingTimeInterval(TimeInterval(ttl))
    }
}

struct MacComputeHeartbeatRequest: Codable, Sendable, Equatable {
    var nodeId: String
    var status: String
    var maxVmSlots: Int
    var activeVmSlots: Int
    var availableVmSlots: Int
    var networkRttMs: Int?
    var userspaceNetworkIsolated: Bool
    var egressRelayEnforced: Bool
    var seatbeltSandboxActive: Bool
    var unprivilegedWorkerUser: Bool
    var accessPolicy: String
    var egressPolicy: String
    var hardware: MacComputeHardwareInfo?
    var challenge: String?
    var attestation: AttestationReport?
}

/// Raw JSON value wrapper used to preserve dynamic job payloads and result objects
/// without losing types or failing on extra backend fields.
enum WorkerJSONValue: Codable, Sendable, Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([WorkerJSONValue])
    case object([String: WorkerJSONValue])

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int64.self) {
            self = .int(i)
        } else if let d = try? container.decode(Double.self) {
            self = .double(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([WorkerJSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: WorkerJSONValue].self) {
            self = .object(obj)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported JSON value")
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null:
            try container.encodeNil()
        case .bool(let b):
            try container.encode(b)
        case .int(let i):
            try container.encode(i)
        case .double(let d):
            try container.encode(d)
        case .string(let s):
            try container.encode(s)
        case .array(let arr):
            try container.encode(arr)
        case .object(let obj):
            try container.encode(obj)
        }
    }

    func decodePayload<T: Decodable>(_ type: T.Type) throws -> T {
        let data = try JSONEncoder().encode(self)
        return try JSONDecoder().decode(type, from: data)
    }
}

/// The signed-in account a job runs for, stated by the backend on every job.
struct MacComputeJobRequester: Codable, Sendable, Equatable {
    var userId: String
    /// `personal`, or `company` for a VM a whole company account can use.
    var scope: String
}

struct MacComputeJobView: Codable, Sendable, Equatable {
    var id: String
    var leaseId: String
    var nodeId: String
    var kind: String
    var state: String?
    var payload: WorkerJSONValue?
    var requester: MacComputeJobRequester?
}

struct MacComputePollResponse: Codable, Sendable, Equatable {
    var job: MacComputeJobView?
}

struct MacComputeCompleteJobRequest: Codable, Sendable, Equatable {
    var status: String
    var error: String?
    var result: WorkerJSONValue?
}

struct MacComputeDrainRequest: Codable, Sendable, Equatable {
    var reason: String
}

struct MacComputeDrainResponse: Codable, Sendable, Equatable {
    var reason: String?
    var activeLeaseIds: [String]?
    var activeVmIds: [String]?
    var node: MacComputeNodeView?
}

// MARK: - Backend HTTP Client

/// Keeps requests, which carry job output and attestation reports, on the connection they were meant for.
private final class BackendConnectionPolicy: NSObject, URLSessionTaskDelegate, Sendable {
    private let trustAnchors: [SecCertificate]?

    init(trustAnchors: [SecCertificate]?) { self.trustAnchors = trustAnchors }

    /// Refuses every redirect. A 307 or 308 would repeat the whole request body to another server.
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

/// Certificate trust that the owner of the Mac cannot extend.
enum SystemTrust {
    /// The root certificates that ship with macOS, without any added in Keychain Access or by a profile.
    static func rootCertificates() throws -> [SecCertificate] {
        var anchors: CFArray?
        // The system domain is read-only. The admin and user domains are the ones an owner can change.
        let status = SecTrustSettingsCopyCertificates(.system, &anchors)
        let roots = (anchors as? [SecCertificate] ?? []).filter { !isRestricted($0) }
        guard status == errSecSuccess, !roots.isEmpty else {
            throw EgressRelayError.protocolError("The macOS root certificates are unavailable (OSStatus \(status))")
        }
        return roots
    }

    /// Whether macOS ships settings that distrust this root or limit it. Naming a certificate as an
    /// anchor skips those settings, so only roots without any are used.
    private static func isRestricted(_ certificate: SecCertificate) -> Bool {
        var settings: CFArray?
        let status = SecTrustSettingsCopyTrustSettings(certificate, .system, &settings)
        return !(status == errSecItemNotFound || (status == errSecSuccess && permitsEverything(settings as? [[String: Any]])))
    }

    /// An empty list means "always trust as a root"; so does an entry that names no other condition.
    static func permitsEverything(_ settings: [[String: Any]]?) -> Bool {
        guard let settings else { return false }
        return settings.isEmpty || settings.allSatisfy { entry in
            let result = (entry[kSecTrustSettingsResult] as? NSNumber)?.uint32Value ?? SecTrustSettingsResult.trustRoot.rawValue
            return result == SecTrustSettingsResult.trustRoot.rawValue && Set(entry.keys).subtracting([kSecTrustSettingsResult]).isEmpty
        }
    }

    static func evaluate(_ trust: SecTrust, onlyTrusting anchors: [SecCertificate]) -> Bool {
        guard !anchors.isEmpty else { return false }
        return SecTrustSetAnchorCertificates(trust, anchors as CFArray) == errSecSuccess &&
            SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess &&
            SecTrustEvaluateWithError(trust, nil)
    }
}

/// Authenticated HTTP client for Ditto `/api/v5/mac-compute/*` control-plane endpoints.
/// Uses an ephemeral `URLSession` (zero disk caches/cookies) and never logs bearer tokens.
final class MacComputeBackendClient: @unchecked Sendable {
    static let maxResponseBytes = 16 * 1024 * 1024

    let baseURL: URL
    private let apiToken: String
    private let connectionPolicy: BackendConnectionPolicy
    private let session: URLSession
    private let completeMaxRetries: Int
    private let completeRetryBaseDelayNs: UInt64

    static func makeSessionConfiguration(
        requestTimeoutSeconds: TimeInterval,
        trustAnchors: [SecCertificate]?
    ) -> URLSessionConfiguration {
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.timeoutIntervalForRequest = requestTimeoutSeconds
        sessionConfig.timeoutIntervalForResource = max(60, requestTimeoutSeconds * 2)
        sessionConfig.httpCookieAcceptPolicy = .never
        sessionConfig.httpShouldSetCookies = false
        sessionConfig.urlCache = nil
        sessionConfig.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        sessionConfig.tlsMinimumSupportedProtocolVersion = .TLSv12
        if trustAnchors != nil {
            // In public_pool mode, ignore host-configured system proxies so an untrusted operator
            // cannot divert Ditto control-plane traffic through a local proxy.
            sessionConfig.connectionProxyDictionary = [:]
        }
        return sessionConfig
    }

    init(
        baseURL: URL,
        apiToken: String,
        requestTimeoutSeconds: TimeInterval = 30,
        completeMaxRetries: Int = 5,
        completeRetryBaseDelayNs: UInt64 = 250_000_000,
        trustAnchors: [SecCertificate]? = nil
    ) {
        self.baseURL = baseURL
        self.apiToken = apiToken
        self.completeMaxRetries = max(0, completeMaxRetries)
        self.completeRetryBaseDelayNs = max(1_000_000, completeRetryBaseDelayNs)
        let policy = BackendConnectionPolicy(trustAnchors: trustAnchors)
        self.connectionPolicy = policy
        let sessionConfig = Self.makeSessionConfiguration(
            requestTimeoutSeconds: requestTimeoutSeconds,
            trustAnchors: trustAnchors
        )
        self.session = URLSession(
            configuration: sessionConfig,
            delegate: policy,
            delegateQueue: nil
        )
    }

    static func isRetryableHTTPStatus(_ statusCode: Int) -> Bool {
        statusCode == 429 || (500...599).contains(statusCode)
    }

    private static func isRetryableURLError(_ error: Error) -> Bool {
        guard let urlError = error as? URLError else { return false }
        switch urlError.code {
        case .timedOut, .networkConnectionLost, .cannotConnectToHost, .notConnectedToInternet:
            return true
        default:
            return false
        }
    }

    deinit {
        session.invalidateAndCancel()
    }

    func requestChallenge() async throws -> MacComputeChallengeResponse {
        struct EmptyBody: Encodable {}
        return try await postJSON(
            path: "/api/v5/mac-compute/challenge",
            body: EmptyBody(),
            responseType: MacComputeChallengeResponse.self
        )
    }

    func enroll(_ request: MacComputeEnrollRequest) async throws -> MacComputeEnrollResponse {
        try await postJSON(
            path: "/api/v5/mac-compute/enroll",
            body: request,
            responseType: MacComputeEnrollResponse.self
        )
    }

    func createEgressSession(nodeId: String) async throws -> MacComputeEgressSessionResponse {
        struct EmptyBody: Encodable {}
        let encodedID = try Self.escapePathSegment(nodeId)
        return try await postJSON(
            path: "/api/v5/mac-compute/nodes/\(encodedID)/egress-session",
            body: EmptyBody(),
            responseType: MacComputeEgressSessionResponse.self
        )
    }

    func heartbeat(_ request: MacComputeHeartbeatRequest) async throws {
        _ = try await postRaw(path: "/api/v5/mac-compute/heartbeat", body: request)
    }

    func pollJob(nodeId: String) async throws -> MacComputeJobView? {
        struct EmptyBody: Encodable {}
        let encodedID = try Self.escapePathSegment(nodeId)
        let response = try await postJSON(
            path: "/api/v5/mac-compute/nodes/\(encodedID)/jobs/poll",
            body: EmptyBody(),
            responseType: MacComputePollResponse.self
        )
        return response.job
    }

    func completeJob(
        nodeId: String,
        jobId: String,
        request: MacComputeCompleteJobRequest
    ) async throws {
        let encodedNode = try Self.escapePathSegment(nodeId)
        let encodedJob = try Self.escapePathSegment(jobId)
        let path = "/api/v5/mac-compute/nodes/\(encodedNode)/jobs/\(encodedJob)/complete"

        var attempt = 0
        while true {
            do {
                _ = try await postRaw(path: path, body: request)
                return
            } catch let WorkerDaemonError.httpError(statusCode, _, _, retryAfterSeconds)
                where Self.isRetryableHTTPStatus(statusCode) && attempt < completeMaxRetries
            {
                let expDelayNs = min(completeRetryBaseDelayNs << UInt64(attempt), 4_000_000_000)
                let headerDelayNs = retryAfterSeconds.map { UInt64(min(max($0, 0), 10.0) * 1_000_000_000) } ?? 0
                let sleepNs = max(expDelayNs, headerDelayNs)
                attempt += 1
                try? await Task.sleep(nanoseconds: sleepNs)
                if Task.isCancelled {
                    throw CancellationError()
                }
            } catch let error where Self.isRetryableURLError(error) && attempt < completeMaxRetries {
                let expDelayNs = min(completeRetryBaseDelayNs << UInt64(attempt), 4_000_000_000)
                attempt += 1
                try? await Task.sleep(nanoseconds: expDelayNs)
                if Task.isCancelled {
                    throw CancellationError()
                }
            }
        }
    }

    func drain(nodeId: String, reason: String) async throws -> MacComputeDrainResponse? {
        let encodedNode = try Self.escapePathSegment(nodeId)
        let data = try await postRaw(
            path: "/api/v5/mac-compute/nodes/\(encodedNode)/drain",
            body: MacComputeDrainRequest(reason: reason)
        )
        guard !data.isEmpty else { return nil }
        return try? JSONDecoder().decode(MacComputeDrainResponse.self, from: data)
    }

    // MARK: - Internal Request Plumbing

    static func escapePathSegment(_ value: String) throws -> String {
        guard !["", ".", ".."].contains(value) else {
            throw WorkerDaemonError.decodingError(path: "/api/v5/mac-compute", detail: "Invalid identifier '\(value)'")
        }
        return value.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? value
    }

    private func endpointURL(for path: String) throws -> URL {
        var baseString = baseURL.absoluteString
        while baseString.hasSuffix("/") {
            baseString.removeLast()
        }
        let normalizedPath = path.hasPrefix("/") ? path : "/\(path)"
        guard let url = URL(string: baseString + normalizedPath) else {
            throw WorkerDaemonError.invalidBackendURL("Could not compose URL for \(normalizedPath)")
        }
        return url
    }

    private func postJSON<Body: Encodable, Response: Decodable>(
        path: String,
        body: Body,
        responseType: Response.Type
    ) async throws -> Response {
        let data = try await postRaw(path: path, body: body)
        do {
            return try JSONDecoder().decode(Response.self, from: data)
        } catch {
            throw WorkerDaemonError.decodingError(path: path, detail: error.localizedDescription)
        }
    }

    private func postRaw<Body: Encodable>(path: String, body: Body) async throws -> Data {
        let url = try endpointURL(for: path)
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("Bearer \(apiToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        request.httpBody = try encoder.encode(body)

        let (bytes, response) = try await session.bytes(for: request, delegate: connectionPolicy)
        guard let http = response as? HTTPURLResponse else {
            bytes.task.cancel()
            throw WorkerDaemonError.httpError(statusCode: 0, path: path, message: "Non-HTTP response")
        }
        if http.expectedContentLength > Int64(Self.maxResponseBytes) {
            bytes.task.cancel()
            throw WorkerDaemonError.decodingError(
                path: path,
                detail: "Backend response exceeded maximum allowed size (\(Self.maxResponseBytes) bytes)"
            )
        }
        var data = Data()
        if http.expectedContentLength > 0 {
            data.reserveCapacity(min(Int(http.expectedContentLength), 65_536))
        }
        for try await byte in bytes {
            guard data.count < Self.maxResponseBytes else {
                bytes.task.cancel()
                throw WorkerDaemonError.decodingError(
                    path: path,
                    detail: "Backend response exceeded maximum allowed size (\(Self.maxResponseBytes) bytes)"
                )
            }
            data.append(byte)
        }
        guard (200...299).contains(http.statusCode) else {
            let bodyText = String(data: data.prefix(1024), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let retryAfterSeconds: TimeInterval? = http.value(forHTTPHeaderField: "Retry-After")
                .flatMap { Double($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
                .flatMap { $0.isFinite && $0 > 0 ? $0 : nil }
            throw WorkerDaemonError.httpError(
                statusCode: http.statusCode,
                path: path,
                message: bodyText.isEmpty ? HTTPURLResponse.localizedString(forStatusCode: http.statusCode) : bodyText,
                retryAfterSeconds: retryAfterSeconds
            )
        }
        return data
    }
}

// MARK: - Job Execution Contract & Sandboxed Workspace Executor

/// Structured completion payload returned by a `WorkerJobExecuting` driver for a claimed job.
struct WorkerJobOutcome: Sendable, Equatable {
    var status: String
    var result: WorkerJSONValue?
    var error: String?

    static func completed(_ result: WorkerJSONValue) -> WorkerJobOutcome {
        WorkerJobOutcome(status: "completed", result: result, error: nil)
    }

    static func failed(_ message: String) -> WorkerJobOutcome {
        WorkerJobOutcome(status: "failed", result: nil, error: message)
    }
}

protocol WorkerJobExecuting: Sendable {
    var activeLeaseCount: Int { get async }
    func execute(job: MacComputeJobView) async -> WorkerJobOutcome
    func cleanupAllLeases() async
}

// MARK: - Job Payload Decoders

private struct StartVMJobPayload: Decodable {
    var leaseId: String?
    var size: String?
    var vcpu: Int?
    var memoryGib: Int?
    var image: String?
    var workDir: String?
    var resume: Bool?
}

private struct ExecJobPayload: Decodable {
    var leaseId: String?
    var argv: [String]
    var cwd: String?
    var timeoutSeconds: Int?
}

private struct WriteFileJobPayload: Decodable {
    var leaseId: String?
    var path: String
    var dataBase64: String
}

private struct ReadFileJobPayload: Decodable {
    var leaseId: String?
    var path: String
    var maxBytes: Int?
}

private struct LifecycleVMJobPayload: Decodable {
    var leaseId: String?
}

private struct DesktopScreenshotJobPayload: Decodable {
    var leaseId: String?
    var format: String?
    var maxBytes: Int?
}

/// Shared handler for `owner_only` interactive desktop jobs across both executors.
private enum WorkerDesktopJobRouter {
    static func handle(
        job: MacComputeJobView,
        accessPolicy: WorkerAccessPolicy,
        desktopController: OwnerDesktopController?
    ) async -> WorkerJobOutcome {
        guard accessPolicy == .ownerOnly else {
            return .failed(
                OwnerDesktopError.forbiddenInPublicPool(
                    "Job kind '\(job.kind)' is unconditionally forbidden in public_pool"
                ).localizedDescription
            )
        }
        guard let controller = desktopController else {
            return .failed(
                OwnerDesktopError.desktopDisabled(
                    "Job kind '\(job.kind)' requires --enable-desktop in owner_only mode"
                ).localizedDescription
            )
        }
        do {
            switch job.kind {
            case "desktop_status":
                let status = await controller.status()
                return .completed(try OwnerDesktopController.encodeJSONValue(status))

            case "desktop_screenshot":
                let payload = try job.payload?.decodePayload(DesktopScreenshotJobPayload.self)
                let shot = try await controller.captureScreenshot(
                    format: payload?.format ?? "png",
                    maxBytes: payload?.maxBytes ?? NativeMacOSDesktopBackend.defaultMaxScreenshotBytes
                )
                return .completed(try OwnerDesktopController.encodeJSONValue(shot))

            case "desktop_input":
                guard let raw = job.payload else {
                    throw WorkerDaemonError.invalidJobPayload("desktop_input requires payload")
                }
                let req = try raw.decodePayload(OwnerDesktopInputRequest.self)
                let result = try await controller.performInput(req)
                return .completed(try OwnerDesktopController.encodeJSONValue(result))

            case "open_app":
                guard let raw = job.payload else {
                    throw WorkerDaemonError.invalidJobPayload("open_app requires payload")
                }
                let req = try raw.decodePayload(OwnerDesktopOpenAppRequest.self)
                let result = try await controller.openApplication(req)
                return .completed(try OwnerDesktopController.encodeJSONValue(result))

            default:
                return .failed("Unsupported desktop job kind '\(job.kind)'")
            }
        } catch {
            return .failed(error.localizedDescription)
        }
    }
}

/// Real-process per-lease workspace executor with strict path-traversal / symlink jail
/// and per-`exec` macOS `/usr/bin/sandbox-exec` Seatbelt confinement.
///
/// Each lease is confined to `<leaseRoot>/<leaseId>/work` (0700). Every `read_file` and
/// `write_file` validates canonical paths + `O_NOFOLLOW` so symlinks or `..` segments can
/// never escape the lease directory, and every `exec` runs with a scrubbed environment
/// under real `/usr/bin/sandbox-exec`. Seatbelt cannot nest, so `exec` is refused when the worker
/// itself is already sandboxed: the inherited profile would expose every lease.
actor SandboxedWorkspaceExecutor: WorkerJobExecuting {
    static let defaultMaxReadBytes = 4 * 1024 * 1024
    static let hardMaxReadBytes = 6 * 1024 * 1024
    static let maxExecOutputBytes = 2 * 1024 * 1024
    static let defaultExecTimeoutSeconds = 60
    static let maxExecTimeoutSeconds = 600

    let leaseRootPath: String
    let canonicalLeaseRootPath: String
    let maxSlots: Int
    /// Always true in the shipped worker. Tests that do not exercise isolation may turn it off.
    let enforceSeatbeltOnExec: Bool
    let accessPolicy: WorkerAccessPolicy
    let desktopController: OwnerDesktopController?

    private var activeLeases: Set<String> = []
    private var createdLeases: Set<String> = []
    private let isWorkerSandboxed: @Sendable () -> Bool
    private let tenantCleanupTimeout: TimeInterval
    /// Execs whose processes could not all be killed. No new exec starts until they are gone.
    private var uncleanedExecs: [TenantProcessMarker] = []

    init(
        leaseRoot: String,
        maxSlots: Int = 2,
        enforceSeatbeltOnExec: Bool = true,
        accessPolicy: WorkerAccessPolicy = .ownerOnly,
        desktopController: OwnerDesktopController? = nil,
        isWorkerSandboxed: @escaping @Sendable () -> Bool = { WorkerSandbox.isCurrentProcessSandboxed() },
        tenantCleanupTimeout: TimeInterval = 5
    ) throws {
        if accessPolicy == .publicPool, desktopController != nil {
            throw OwnerDesktopError.forbiddenInPublicPool(
                "SandboxedWorkspaceExecutor cannot attach OwnerDesktopController in public_pool"
            )
        }
        let trimmed = leaseRoot.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.hasPrefix("/") else {
            throw WorkerDaemonError.driverError("leaseRoot must be an absolute path")
        }
        try FileManager.default.createDirectory(
            atPath: trimmed,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let canonical = Self.posixCanonicalPath(trimmed)
        if enforceSeatbeltOnExec && (canonical == "/Users" || canonical.hasPrefix("/Users/") ||
            canonical == "/Volumes" || canonical.hasPrefix("/Volumes/")) {
            throw WorkerDaemonError.workspaceJailViolation(
                "Sandboxed lease root '\(canonical)' must not reside inside /Users or /Volumes"
            )
        }
        self.leaseRootPath = trimmed
        self.canonicalLeaseRootPath = canonical
        self.maxSlots = max(1, maxSlots)
        self.enforceSeatbeltOnExec = enforceSeatbeltOnExec
        self.accessPolicy = accessPolicy
        self.desktopController = desktopController
        self.isWorkerSandboxed = isWorkerSandboxed
        self.tenantCleanupTimeout = tenantCleanupTimeout
    }

    var activeLeaseCount: Int {
        activeLeases.count
    }

    func execute(job: MacComputeJobView) async -> WorkerJobOutcome {
        do {
            switch job.kind {
            case "start_vm":
                return try handleStartVM(job)
            case "exec":
                return try await handleExec(job)
            case "write_file":
                return try handleWriteFile(job)
            case "read_file":
                return try handleReadFile(job)
            case "stop_vm":
                return try handleStopOrDeleteVM(job, wipeWorkspace: false)
            case "delete_vm":
                return try handleStopOrDeleteVM(job, wipeWorkspace: true)
            case "desktop_status", "desktop_screenshot", "desktop_input", "open_app":
                return await WorkerDesktopJobRouter.handle(
                    job: job,
                    accessPolicy: accessPolicy,
                    desktopController: desktopController
                )
            default:
                return .failed("Unsupported job kind '\(job.kind)'")
            }
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    func cleanupAllLeases() async {
        let leases = activeLeases.union(createdLeases)
        activeLeases.removeAll()
        createdLeases.removeAll()
        for leaseId in leases {
            if let dir = try? leaseBaseDirectory(for: leaseId) {
                try? FileManager.default.removeItem(atPath: dir)
            }
        }
    }

    // MARK: - Lease Validation & Path Jail

    static func validateLeaseID(_ leaseId: String) throws -> String {
        let trimmed = leaseId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed != ".",
              trimmed != "..",
              !trimmed.contains("/"),
              !trimmed.contains("\\"),
              !trimmed.contains("\0"),
              trimmed.range(of: #"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"#, options: .regularExpression) != nil else {
            throw WorkerDaemonError.invalidLeaseID(leaseId)
        }
        return trimmed
    }

    /// The lease a job acts on is always the one it was issued for. A payload may repeat that ID
    /// but can never select a different lease.
    static func leaseID(for job: MacComputeJobView, payloadLeaseID: String?) throws -> String {
        let leaseId = try validateLeaseID(job.leaseId)
        if let payloadLeaseID, try validateLeaseID(payloadLeaseID) != leaseId {
            throw WorkerDaemonError.invalidJobPayload("payload leaseId does not match the job's lease")
        }
        return leaseId
    }

    func leaseBaseDirectory(for leaseId: String) throws -> String {
        let safeID = try Self.validateLeaseID(leaseId)
        return (canonicalLeaseRootPath as NSString).appendingPathComponent(safeID)
    }

    func leaseWorkDirectory(for leaseId: String) throws -> String {
        let base = try leaseBaseDirectory(for: leaseId)
        return (base as NSString).appendingPathComponent("work")
    }

    private func leaseTempDirectory(for leaseId: String) throws -> String {
        let base = try leaseBaseDirectory(for: leaseId)
        return (base as NSString).appendingPathComponent("tmp")
    }

    private func ensureLeaseDirectories(for leaseId: String) throws -> (base: String, work: String, tmp: String) {
        let safeID = try Self.validateLeaseID(leaseId)
        let base = try leaseBaseDirectory(for: safeID)
        let work = try leaseWorkDirectory(for: safeID)
        let tmp = try leaseTempDirectory(for: safeID)

        let rootFD = Darwin.open(canonicalLeaseRootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard rootFD >= 0 else {
            throw WorkerDaemonError.driverError("Failed to open lease root directory (errno \(errno))")
        }
        defer { Darwin.close(rootFD) }

        func ensurePinnedDirectory(in parentFD: Int32, name: String) throws -> Int32 {
            if Darwin.mkdirat(parentFD, name, 0o700) != 0 && errno != EEXIST {
                let err = errno
                throw WorkerDaemonError.driverError(
                    "Failed to create lease directory '\(name)' (errno \(err))"
                )
            }
            let fd = Darwin.openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else {
                let err = errno
                if err == ELOOP || err == ENOTDIR {
                    throw WorkerDaemonError.workspaceJailViolation(
                        "Lease workspace component '\(name)' is not a real directory"
                    )
                }
                throw WorkerDaemonError.driverError(
                    "Failed to open lease directory '\(name)' (errno \(err))"
                )
            }
            _ = Darwin.fchmod(fd, 0o700)
            return fd
        }

        let baseFD = try ensurePinnedDirectory(in: rootFD, name: safeID)
        defer { Darwin.close(baseFD) }

        let workFD = try ensurePinnedDirectory(in: baseFD, name: "work")
        Darwin.close(workFD)

        let tmpFD = try ensurePinnedDirectory(in: baseFD, name: "tmp")
        Darwin.close(tmpFD)

        return (base, work, tmp)
    }

    /// Fails closed if `<leaseRoot>/<leaseId>` or `<leaseRoot>/<leaseId>/work` already exists
    /// as a symlink or non-directory, preventing a planted `work` symlink from hijacking jail checks.
    private func verifyPinnedLeaseWorkDirectoriesIfPresent(safeLeaseID: String) throws {
        let rootFD = Darwin.open(canonicalLeaseRootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard rootFD >= 0 else {
            throw WorkerDaemonError.driverError("Failed to open lease root directory (errno \(errno))")
        }
        var currentFD = rootFD
        defer {
            if currentFD >= 0 {
                Darwin.close(currentFD)
            }
        }
        for component in [safeLeaseID, "work"] {
            let nextFD = Darwin.openat(currentFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if nextFD < 0 {
                let err = errno
                if err == ENOENT {
                    return
                }
                if err == ELOOP || err == ENOTDIR {
                    throw WorkerDaemonError.workspaceJailViolation(
                        "Lease workspace component '\(component)' is not a real directory"
                    )
                }
                throw WorkerDaemonError.driverError(
                    "Failed to open lease workspace component '\(component)' (errno \(err))"
                )
            }
            Darwin.close(currentFD)
            currentFD = nextFD
        }
    }

    /// Resolves a path deterministically using POSIX `realpath(3)` (walking up to the nearest
    /// existing ancestor for not-yet-created leaves) so `/var` and `/tmp` always canonicalize
    /// consistently to `/private/var` and `/private/tmp` without Foundation's `/private`-stripping quirk.
    static func posixCanonicalPath(_ path: String) -> String {
        let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
        if realpath(standardized, &buf) != nil {
            let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
            return String(decoding: bytes, as: UTF8.self)
        }
        // Leaf does not exist yet: resolve the deepest existing ancestor and re-append trailing components.
        var tail: [String] = []
        var cursor = standardized
        while cursor != "/" && !cursor.isEmpty {
            let name = (cursor as NSString).lastPathComponent
            let parent = (cursor as NSString).deletingLastPathComponent
            if parent == cursor { break }
            tail.append(name)
            cursor = parent
            if realpath(cursor, &buf) != nil {
                let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                var resolved = String(decoding: bytes, as: UTF8.self)
                for comp in tail.reversed() {
                    resolved = (resolved as NSString).appendingPathComponent(comp)
                }
                return resolved
            }
        }
        return standardized
    }

    /// Parses and validates a tenant-supplied path into clean relative components strictly inside
    /// `<leaseRoot>/<leaseId>/work`, rejecting NUL bytes, `..` traversals, and out-of-jail absolute paths.
    private func resolveJailedComponents(leaseId: String, rawPath: String) throws -> (canonicalWorkDir: String, components: [String]) {
        let safeLeaseID = try Self.validateLeaseID(leaseId)
        try verifyPinnedLeaseWorkDirectoriesIfPresent(safeLeaseID: safeLeaseID)
        let canonicalWorkDir = try leaseWorkDirectory(for: safeLeaseID)
        let rawWorkDir = ((leaseRootPath as NSString).appendingPathComponent(safeLeaseID) as NSString)
            .appendingPathComponent("work")
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !trimmed.contains("\0") else {
            throw WorkerDaemonError.workspaceJailViolation("Path contains NUL byte")
        }

        let relativeSubpath: String
        if trimmed.isEmpty || trimmed == "." || trimmed == "/work" || trimmed == "/work/" {
            relativeSubpath = ""
        } else if trimmed.hasPrefix("/work/") {
            relativeSubpath = String(trimmed.dropFirst("/work/".count))
        } else if trimmed == canonicalWorkDir || trimmed == rawWorkDir {
            relativeSubpath = ""
        } else if trimmed.hasPrefix(canonicalWorkDir + "/") {
            relativeSubpath = String(trimmed.dropFirst(canonicalWorkDir.count + 1))
        } else if trimmed.hasPrefix(rawWorkDir + "/") {
            relativeSubpath = String(trimmed.dropFirst(rawWorkDir.count + 1))
        } else if trimmed.hasPrefix("/") {
            throw WorkerDaemonError.workspaceJailViolation(
                "Absolute path '\(trimmed)' escapes lease workspace jail"
            )
        } else {
            relativeSubpath = trimmed
        }

        // Reject any `..` traversal component explicitly before touching the filesystem.
        let components = relativeSubpath.split(separator: "/", omittingEmptySubsequences: true)
        var cleanComponents: [String] = []
        for comp in components {
            let s = String(comp)
            if s == ".." {
                throw WorkerDaemonError.workspaceJailViolation(
                    "Path '\(rawPath)' contains forbidden parent traversal ('..')"
                )
            }
            if s == "." { continue }
            cleanComponents.append(s)
        }

        return (canonicalWorkDir, cleanComponents)
    }

    /// Resolves a tenant-supplied file or working-directory path strictly inside `<leaseRoot>/<leaseId>/work`.
    /// Rejects `..` traversals, out-of-jail absolute paths (`/etc/passwd`, `/Users/...`), and symlink escapes.
    func resolveJailedPath(leaseId: String, rawPath: String) throws -> String {
        let (canonicalWorkDir, cleanComponents) = try resolveJailedComponents(leaseId: leaseId, rawPath: rawPath)

        let standardizedPath: String = cleanComponents.reduce(canonicalWorkDir) { partial, comp in
            (partial as NSString).appendingPathComponent(comp)
        }
        guard Self.isPath(standardizedPath, insideDirectory: canonicalWorkDir) else {
            throw WorkerDaemonError.workspaceJailViolation("Path '\(rawPath)' escapes lease workspace jail")
        }

        // Walk existing prefix components and ensure NO symlink anywhere along the path resolves outside the jail.
        var cursorPath = canonicalWorkDir
        for component in cleanComponents {
            let nextPath = (cursorPath as NSString).appendingPathComponent(component)
            var st = stat()
            if lstat(nextPath, &st) == 0 {
                let resolved = Self.posixCanonicalPath(nextPath)
                guard Self.isPath(resolved, insideDirectory: canonicalWorkDir) else {
                    throw WorkerDaemonError.workspaceJailViolation(
                        "Symlink or resolved path '\(component)' escapes lease workspace jail"
                    )
                }
            }
            cursorPath = nextPath
        }

        return standardizedPath
    }

    private enum PinnedLeaseOpenMode {
        case read
        case writeCreateParents
    }

    /// Pins `<leaseRoot>/<leaseId>/work` with a directory file descriptor and walks every parent
    /// component with `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` before opening the leaf
    /// relative to the pinned parent FD. Eliminates TOCTOU symlink-replacement races by concurrent
    /// tenant `exec` processes for both reads and writes.
    /// Returns `nil` when `mode == .read` and an intermediate directory or leaf does not exist (`ENOENT`).
    private func openPinnedLeaseFile(
        leaseId: String,
        rawPath: String,
        mode: PinnedLeaseOpenMode
    ) throws -> Int32? {
        let safeLeaseID = try Self.validateLeaseID(leaseId)
        let (_, cleanComponents) = try resolveJailedComponents(leaseId: safeLeaseID, rawPath: rawPath)
        guard let leaf = cleanComponents.last else {
            throw WorkerDaemonError.workspaceJailViolation(
                mode == .writeCreateParents
                    ? "Cannot overwrite workspace root directory as a file"
                    : "Target '\(rawPath)' is not a regular file"
            )
        }

        // Pin from the worker-owned lease root down through `<leaseId>/work` using O_NOFOLLOW
        // at every step so even a tenant replacing `<leaseId>/work` with a symlink cannot escape.
        let rootFD = Darwin.open(canonicalLeaseRootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard rootFD >= 0 else {
            throw WorkerDaemonError.driverError("Failed to open lease root directory (errno \(errno))")
        }
        var currentFD = rootFD
        defer {
            if currentFD >= 0 {
                Darwin.close(currentFD)
            }
        }

        for fixedComponent in [safeLeaseID, "work"] {
            let nextFD = Darwin.openat(currentFD, fixedComponent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard nextFD >= 0 else {
                let err = errno
                if err == ENOENT, mode == .read {
                    return nil
                }
                if err == ELOOP || err == ENOTDIR {
                    throw WorkerDaemonError.workspaceJailViolation(
                        "Lease workspace component '\(fixedComponent)' is not a real directory"
                    )
                }
                throw WorkerDaemonError.driverError(
                    "Failed to open lease workspace component '\(fixedComponent)' (errno \(err))"
                )
            }
            Darwin.close(currentFD)
            currentFD = nextFD
        }

        for component in cleanComponents.dropLast() {
            var nextFD = Darwin.openat(currentFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if nextFD < 0 {
                let err = errno
                if err == ELOOP || err == ENOTDIR {
                    throw WorkerDaemonError.workspaceJailViolation(
                        "Refusing to traverse symlink or non-directory component '\(component)' inside lease workspace"
                    )
                }
                if err == ENOENT {
                    switch mode {
                    case .read:
                        return nil
                    case .writeCreateParents:
                        if Darwin.mkdirat(currentFD, component, 0o700) != 0 && errno != EEXIST {
                            let mkErr = errno
                            throw WorkerDaemonError.driverError(
                                "Failed to create directory '\(component)' in lease workspace (errno \(mkErr))"
                            )
                        }
                        nextFD = Darwin.openat(currentFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                        if nextFD < 0 {
                            let retryErr = errno
                            if retryErr == ELOOP || retryErr == ENOTDIR {
                                throw WorkerDaemonError.workspaceJailViolation(
                                    "Refusing to traverse symlink or non-directory component '\(component)' inside lease workspace"
                                )
                            }
                            throw WorkerDaemonError.driverError(
                                "Failed to open directory '\(component)' in lease workspace (errno \(retryErr))"
                            )
                        }
                    }
                } else {
                    throw WorkerDaemonError.driverError(
                        "Failed to open directory '\(component)' in lease workspace (errno \(err))"
                    )
                }
            }
            Darwin.close(currentFD)
            currentFD = nextFD
        }

        let fileFD: Int32
        switch mode {
        case .read:
            fileFD = Darwin.openat(currentFD, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            if fileFD < 0 {
                let err = errno
                if err == ENOENT {
                    return nil
                }
                if err == ELOOP {
                    throw WorkerDaemonError.workspaceJailViolation("Refusing to follow symlink on read_file")
                }
                throw WorkerDaemonError.driverError("Failed to read '\(rawPath)' (errno \(err))")
            }
        case .writeCreateParents:
            fileFD = Darwin.openat(
                currentFD,
                leaf,
                O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                0o600
            )
            if fileFD < 0 {
                let err = errno
                if err == ELOOP {
                    throw WorkerDaemonError.workspaceJailViolation("Refusing to write through symlink inside lease workspace")
                }
                if err == EISDIR {
                    throw WorkerDaemonError.workspaceJailViolation("Cannot overwrite directory as a file")
                }
                if err == ENXIO {
                    throw WorkerDaemonError.workspaceJailViolation("Target '\(rawPath)' is not a regular file")
                }
                throw WorkerDaemonError.driverError("Failed to open '\(rawPath)' for write (errno \(err))")
            }
        }

        var st = stat()
        guard fstat(fileFD, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            Darwin.close(fileFD)
            throw WorkerDaemonError.workspaceJailViolation("Target '\(rawPath)' is not a regular file")
        }

        let fdFlags = Darwin.fcntl(fileFD, F_GETFL, 0)
        if fdFlags >= 0 && (fdFlags & O_NONBLOCK) != 0 {
            _ = Darwin.fcntl(fileFD, F_SETFL, fdFlags & ~O_NONBLOCK)
        }
        return fileFD
    }

    private static func isPath(_ path: String, insideDirectory directory: String) -> Bool {
        if path == directory { return true }
        let prefix = directory.hasSuffix("/") ? directory : directory + "/"
        return path.hasPrefix(prefix)
    }

    // MARK: - Job Handlers

    /// Enforces the configured `maxSlots` cap before materializing directories or activating
    /// a lease, preventing `write_file`, `read_file`, or `exec` from bypassing the slot limit.
    private func acquireLeaseSlotAndDirectories(for leaseId: String) throws -> (base: String, work: String, tmp: String) {
        if !activeLeases.contains(leaseId) && activeLeases.count >= maxSlots {
            throw WorkerDaemonError.driverError(
                "No available worker slots (\(activeLeases.count)/\(maxSlots) active)"
            )
        }
        let dirs = try ensureLeaseDirectories(for: leaseId)
        activeLeases.insert(leaseId)
        createdLeases.insert(leaseId)
        return dirs
    }

    private func handleStartVM(_ job: MacComputeJobView) throws -> WorkerJobOutcome {
        let payload = try job.payload?.decodePayload(StartVMJobPayload.self)
        let leaseId = try Self.leaseID(for: job, payloadLeaseID: payload?.leaseId)

        _ = try acquireLeaseSlotAndDirectories(for: leaseId)

        return .completed(.object([
            "leaseId": .string(leaseId),
            "started": .bool(true)
        ]))
    }

    private func handleWriteFile(_ job: MacComputeJobView) throws -> WorkerJobOutcome {
        guard let rawPayload = job.payload else {
            throw WorkerDaemonError.invalidJobPayload("write_file requires payload")
        }
        let payload = try rawPayload.decodePayload(WriteFileJobPayload.self)
        let leaseId = try Self.leaseID(for: job, payloadLeaseID: payload.leaseId)

        guard let data = Data(base64Encoded: payload.dataBase64) else {
            throw WorkerDaemonError.invalidJobPayload("write_file dataBase64 is not valid base64")
        }
        _ = try acquireLeaseSlotAndDirectories(for: leaseId)

        guard let fd = try openPinnedLeaseFile(
            leaseId: leaseId,
            rawPath: payload.path,
            mode: .writeCreateParents
        ) else {
            throw WorkerDaemonError.driverError("Failed to open '\(payload.path)' for write")
        }
        defer { Darwin.close(fd) }

        let wroteAll: Bool = data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return data.isEmpty }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                if n == 0 { return false }
                written += n
            }
            return true
        }
        guard wroteAll else {
            throw WorkerDaemonError.driverError("Short write on '\(payload.path)' (errno \(errno))")
        }

        return .completed(.object([
            "ok": .bool(true),
            "bytesWritten": .int(Int64(data.count))
        ]))
    }

    private func handleReadFile(_ job: MacComputeJobView) throws -> WorkerJobOutcome {
        guard let rawPayload = job.payload else {
            throw WorkerDaemonError.invalidJobPayload("read_file requires payload")
        }
        let payload = try rawPayload.decodePayload(ReadFileJobPayload.self)
        let leaseId = try Self.leaseID(for: job, payloadLeaseID: payload.leaseId)

        let requestedMax = payload.maxBytes ?? Self.defaultMaxReadBytes
        let limit = max(1, min(requestedMax > 0 ? requestedMax : Self.defaultMaxReadBytes, Self.hardMaxReadBytes))

        // Read-only operations must neither materialize new lease directories nor consume a
        // VM slot in `activeLeases`. If the lease or file does not exist, openPinnedLeaseFile
        // returns nil (while still enforcing lease ID, path traversal, and O_NOFOLLOW checks).
        guard let fd = try openPinnedLeaseFile(
            leaseId: leaseId,
            rawPath: payload.path,
            mode: .read
        ) else {
            return .completed(.object([
                "notFound": .bool(true)
            ]))
        }
        defer { Darwin.close(fd) }

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 16_384)
        while data.count < limit {
            let toRead = min(buf.count, limit - data.count)
            let n = Darwin.read(fd, &buf, toRead)
            if n < 0 {
                if errno == EINTR { continue }
                throw WorkerDaemonError.driverError("Read error on '\(payload.path)' (errno \(errno))")
            }
            if n == 0 { break }
            data.append(buf, count: n)
        }

        var truncated = false
        if data.count == limit {
            var probe = [UInt8](repeating: 0, count: 1)
            var n: Int
            repeat {
                n = Darwin.read(fd, &probe, 1)
            } while n < 0 && errno == EINTR
            guard n >= 0 else {
                throw WorkerDaemonError.driverError("Read error on '\(payload.path)' (errno \(errno))")
            }
            truncated = n > 0
        }

        return .completed(.object([
            "dataBase64": .string(data.base64EncodedString()),
            "truncated": .bool(truncated)
        ]))
    }

    private func handleExec(_ job: MacComputeJobView) async throws -> WorkerJobOutcome {
        guard let rawPayload = job.payload else {
            throw WorkerDaemonError.invalidJobPayload("exec requires payload")
        }
        let payload = try rawPayload.decodePayload(ExecJobPayload.self)
        guard let rawExecutable = payload.argv.first, !rawExecutable.isEmpty else {
            throw WorkerDaemonError.invalidJobPayload("exec argv must be non-empty")
        }
        let leaseId = try Self.leaseID(for: job, payloadLeaseID: payload.leaseId)
        let dirs = try acquireLeaseSlotAndDirectories(for: leaseId)

        let cwdPath: String
        let cwdComponents: [String]
        if let rawCwd = payload.cwd, !rawCwd.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let resolved = try resolveJailedComponents(leaseId: leaseId, rawPath: rawCwd)
            cwdPath = try resolveJailedPath(leaseId: leaseId, rawPath: rawCwd)
            cwdComponents = resolved.components
        } else {
            cwdPath = dirs.work
            cwdComponents = []
        }
        try verifyPinnedLeaseDirectory(leaseId: leaseId, relativeComponents: cwdComponents)

        let executablePath = try resolveExecutablePath(rawExecutable, leaseId: leaseId, insideWorkDir: dirs.work)
        let execArgs = Array(payload.argv.dropFirst())
        let timeoutSeconds = max(
            1,
            min(payload.timeoutSeconds ?? Self.defaultExecTimeoutSeconds, Self.maxExecTimeoutSeconds)
        )

        for marker in uncleanedExecs {
            guard await marker.killAll(timeout: tenantCleanupTimeout) else {
                throw WorkerDaemonError.driverError(Self.uncleanedExecMessage)
            }
            uncleanedExecs.removeAll { $0 == marker }
        }

        let process = Process()
        let tenantMarker = TenantProcessMarker()
        if enforceSeatbeltOnExec {
            guard !isWorkerSandboxed() else {
                throw WorkerDaemonError.workspaceJailViolation(
                    "exec needs its own Seatbelt profile, which cannot be applied inside --sandbox. Run the sandboxed-workspace driver without --sandbox."
                )
            }
            guard FileManager.default.isExecutableFile(atPath: WorkerSandbox.sandboxExecPath) else {
                throw WorkerSandboxError.sandboxExecUnavailable
            }
            guard TenantProcessMarker.isSupported else {
                throw WorkerDaemonError.workspaceJailViolation(
                    "exec is unavailable: this macOS version does not provide sandbox_check, which is needed to stop leftover processes"
                )
            }
            let profile = try Self.generateLeaseExecSeatbeltProfile(
                leaseDir: dirs.base,
                executablePath: executablePath
            ) + tenantMarker.profileRule

            // Passed inline: a profile file could be swapped by the tenant before it is read.
            process.executableURL = URL(fileURLWithPath: WorkerSandbox.sandboxExecPath)
            process.arguments = ["-p", profile, executablePath] + execArgs
        } else {
            process.executableURL = URL(fileURLWithPath: executablePath)
            process.arguments = execArgs
        }

        process.currentDirectoryURL = URL(fileURLWithPath: cwdPath, isDirectory: true)
        let clangCacheDir = (dirs.tmp as NSString).appendingPathComponent("clang-cache")
        let swiftpmCacheDir = (dirs.tmp as NSString).appendingPathComponent("swiftpm-cache")
        process.environment = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": dirs.base,
            "TMPDIR": dirs.tmp,
            "PWD": cwdPath,
            "LC_ALL": "C",
            "CLANG_MODULE_CACHE_PATH": clangCacheDir,
            "SWIFTPM_MODULECACHE_OVERRIDE": swiftpmCacheDir
        ]

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe
        process.standardInput = FileHandle.nullDevice

        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }

        let startClock = ContinuousClock.now
        try process.run()

        // Close parent's write ends immediately so EOF is observed as soon as child writers exit.
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        let stdoutHandle = stdoutPipe.fileHandleForReading
        let stderrHandle = stderrPipe.fileHandleForReading
        defer {
            try? stdoutHandle.close()
            try? stderrHandle.close()
        }

        let stdoutFD = stdoutHandle.fileDescriptor
        let stderrFD = stderrHandle.fileDescriptor
        let drainResult = await withCheckedContinuation { (continuation: CheckedContinuation<ExecDrainResult, Never>) in
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Self.drainProcessOutputWithPoll(
                    process: process,
                    finished: finished,
                    stdoutFD: stdoutFD,
                    stderrFD: stderrFD,
                    timeoutSeconds: timeoutSeconds,
                    maxOutputBytes: Self.maxExecOutputBytes
                )
                continuation.resume(returning: result)
            }
        }
        // Nothing the tenant started may outlive the exec, including detached daemons.
        if enforceSeatbeltOnExec, await !tenantMarker.killAll(timeout: tenantCleanupTimeout) {
            uncleanedExecs.append(tenantMarker)
            throw WorkerDaemonError.driverError(Self.uncleanedExecMessage)
        }

        let elapsed = startClock.duration(to: ContinuousClock.now)
        let durationMs = Int64(elapsed.components.seconds) * 1000
            + Int64(elapsed.components.attoseconds / 1_000_000_000_000_000)

        let exitCode: Int64 = drainResult.timedOut ? 124 : Int64(process.terminationStatus)

        return .completed(.object([
            "exitCode": .int(exitCode),
            "stdout": .string(String(decoding: drainResult.stdout, as: UTF8.self)),
            "stderr": .string(String(decoding: drainResult.stderr, as: UTF8.self)),
            "durationMs": .int(max(0, durationMs)),
            "timedOut": .bool(drainResult.timedOut),
            "stdoutTruncated": .bool(drainResult.stdoutTruncated),
            "stderrTruncated": .bool(drainResult.stderrTruncated)
        ]))
    }

    private static let uncleanedExecMessage =
        "exec left processes that could not be stopped; no further exec will run until they are gone"

    private struct ExecDrainResult: Sendable {
        var stdout: Data
        var stderr: Data
        var stdoutTruncated: Bool
        var stderrTruncated: Bool
        var timedOut: Bool
    }

    /// Synchronously drains child stdout/stderr via `poll(2)` on non-blocking pipe descriptors.
    /// Guarantees bounded completion even if a background descendant inherits and keeps stdout/stderr
    /// open after the direct child exits, with zero background threads or concurrent snapshot races.
    private static func drainProcessOutputWithPoll(
        process: Process,
        finished: DispatchSemaphore,
        stdoutFD: Int32,
        stderrFD: Int32,
        timeoutSeconds: Int,
        maxOutputBytes: Int
    ) -> ExecDrainResult {
        func setNonBlocking(_ fd: Int32) {
            let flags = Darwin.fcntl(fd, F_GETFL, 0)
            if flags >= 0 {
                _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            }
        }
        setNonBlocking(stdoutFD)
        setNonBlocking(stderrFD)

        var stdoutData = Data()
        var stderrData = Data()
        var stdoutTruncated = false
        var stderrTruncated = false
        var stdoutOpen = stdoutFD >= 0
        var stderrOpen = stderrFD >= 0
        var timedOut = false
        var sentTerm = false
        var sentKill = false
        var termSentAt: TimeInterval = 0
        var postExitDeadline: TimeInterval?

        let execDeadline = ProcessInfo.processInfo.systemUptime + TimeInterval(timeoutSeconds)
        var readBuf = [UInt8](repeating: 0, count: 16_384)

        func drainAvailable(fd: Int32, into data: inout Data, truncated: inout Bool) -> Bool {
            while true {
                let n = Darwin.read(fd, &readBuf, readBuf.count)
                if n > 0 {
                    let remaining = maxOutputBytes - data.count
                    if remaining > 0 {
                        if n <= remaining {
                            data.append(readBuf, count: n)
                        } else {
                            data.append(readBuf, count: remaining)
                            truncated = true
                        }
                    } else {
                        truncated = true
                    }
                    continue
                }
                if n == 0 {
                    return false
                }
                let err = errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK { return true }
                return false
            }
        }

        while stdoutOpen || stderrOpen || process.isRunning {
            let now = ProcessInfo.processInfo.systemUptime

            if process.isRunning {
                if !sentTerm && now >= execDeadline {
                    timedOut = true
                    sentTerm = true
                    termSentAt = now
                    process.terminate()
                } else if sentTerm && !sentKill && now >= termSentAt + 1.0 {
                    sentKill = true
                    _ = Darwin.kill(process.processIdentifier, SIGKILL)
                }
            } else if postExitDeadline == nil {
                // Allow a brief window to finish draining buffered pipe bytes after child exit,
                // then stop cleanly even if a rogue descendant kept a pipe FD open.
                postExitDeadline = now + 0.25
            }

            if !stdoutOpen && !stderrOpen {
                if !process.isRunning { break }
                _ = finished.wait(timeout: .now() + .milliseconds(50))
                continue
            }

            if let exitDeadline = postExitDeadline, now >= exitDeadline {
                if stdoutOpen { stdoutOpen = drainAvailable(fd: stdoutFD, into: &stdoutData, truncated: &stdoutTruncated) }
                if stderrOpen { stderrOpen = drainAvailable(fd: stderrFD, into: &stderrData, truncated: &stderrTruncated) }
                break
            }

            var pfds: [pollfd] = []
            if stdoutOpen { pfds.append(pollfd(fd: stdoutFD, events: Int16(POLLIN), revents: 0)) }
            if stderrOpen { pfds.append(pollfd(fd: stderrFD, events: Int16(POLLIN), revents: 0)) }

            let ready = Darwin.poll(&pfds, nfds_t(pfds.count), 50)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 {
                continue
            }

            for pfd in pfds {
                if (pfd.revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                    if pfd.fd == stdoutFD && stdoutOpen {
                        stdoutOpen = drainAvailable(fd: stdoutFD, into: &stdoutData, truncated: &stdoutTruncated)
                    } else if pfd.fd == stderrFD && stderrOpen {
                        stderrOpen = drainAvailable(fd: stderrFD, into: &stderrData, truncated: &stderrTruncated)
                    }
                }
            }
        }

        if process.isRunning {
            _ = Darwin.kill(process.processIdentifier, SIGKILL)
            _ = finished.wait(timeout: .now() + .seconds(1))
        }

        return ExecDrainResult(
            stdout: stdoutData,
            stderr: stderrData,
            stdoutTruncated: stdoutTruncated,
            stderrTruncated: stderrTruncated,
            timedOut: timedOut
        )
    }

    private func handleStopOrDeleteVM(_ job: MacComputeJobView, wipeWorkspace: Bool) throws -> WorkerJobOutcome {
        let payload = try job.payload?.decodePayload(LifecycleVMJobPayload.self)
        let leaseId = try Self.leaseID(for: job, payloadLeaseID: payload?.leaseId)

        activeLeases.remove(leaseId)
        if wipeWorkspace {
            createdLeases.remove(leaseId)
            let baseDir = try leaseBaseDirectory(for: leaseId)
            if FileManager.default.fileExists(atPath: baseDir) {
                try FileManager.default.removeItem(atPath: baseDir)
            }
        }

        return .completed(.object([
            "ok": .bool(true),
            "leaseId": .string(leaseId)
        ]))
    }

    // MARK: - Executable Resolution & Per-Lease Seatbelt Profile

    /// Read-only system locations an `exec` job may run binaries from, besides Xcode and its own lease.
    private static let systemExecutableDirectories = [
        "/bin", "/usr/bin", "/usr/sbin", "/sbin", "/usr/libexec", "/System/Library", "/Library/Developer"
    ]

    /// Rejects anything that could end a quoted SBPL string or start a new form or comment.
    private static func validateProfileLiteral(_ path: String, label: String) throws {
        try WorkerSandbox.validateSandboxPath(path, label: label, forbidUserHomes: true)
        let forbidden = CharacterSet(charactersIn: "\"'\\();").union(.controlCharacters).union(.newlines)
        guard path.rangeOfCharacter(from: forbidden) == nil else {
            throw WorkerSandboxError.invalidPath("\(label) contains characters that are not allowed in a sandbox profile")
        }
    }

    /// Verifies that `<leaseRoot>/<leaseId>/work/<relativeComponents>` exists as a chain of real
    /// directories using `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` so neither `work`
    /// nor any child `cwd` component can escape the lease jail via symlink traversal.
    private func verifyPinnedLeaseDirectory(leaseId: String, relativeComponents: [String]) throws {
        let safeLeaseID = try Self.validateLeaseID(leaseId)
        let rootFD = Darwin.open(canonicalLeaseRootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard rootFD >= 0 else {
            throw WorkerDaemonError.driverError("Failed to open lease root directory (errno \(errno))")
        }
        var currentFD = rootFD
        defer {
            if currentFD >= 0 {
                Darwin.close(currentFD)
            }
        }
        for component in [safeLeaseID, "work"] + relativeComponents {
            let nextFD = Darwin.openat(currentFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard nextFD >= 0 else {
                throw WorkerDaemonError.workspaceJailViolation(
                    "exec cwd does not exist as a directory inside lease workspace"
                )
            }
            Darwin.close(currentFD)
            currentFD = nextFD
        }
    }

    private func resolveExecutablePath(_ raw: String, leaseId: String, insideWorkDir workDir: String) throws -> String {
        guard !raw.contains("\0") else {
            throw WorkerDaemonError.workspaceJailViolation("Executable path contains NUL byte")
        }
        if raw.hasPrefix("/work/") || raw.hasPrefix("./") {
            let jailed = try resolveJailedPath(leaseId: leaseId, rawPath: raw)
            let canonJailed = Self.posixCanonicalPath(jailed)
            guard Self.isPath(canonJailed, insideDirectory: workDir), canonJailed != workDir else {
                throw WorkerDaemonError.workspaceJailViolation(
                    "Executable '\(raw)' escapes lease workspace jail"
                )
            }
            guard FileManager.default.isExecutableFile(atPath: jailed) else {
                throw WorkerDaemonError.driverError("Executable '\(raw)' not found or not executable inside lease workspace")
            }
            return jailed
        }
        if raw.hasPrefix("/") {
            let safeLeaseID = try Self.validateLeaseID(leaseId)
            try verifyPinnedLeaseWorkDirectoriesIfPresent(safeLeaseID: safeLeaseID)
            let canon = Self.posixCanonicalPath(raw)
            let leaseBase = try leaseBaseDirectory(for: safeLeaseID)
            let allowedDirectories = Self.systemExecutableDirectories + Self.resolvedReadOnlyXcodeAppPaths() + [leaseBase]
            guard allowedDirectories.contains(where: { Self.isPath(canon, insideDirectory: $0) && canon != $0 }) else {
                throw WorkerDaemonError.workspaceJailViolation(
                    "Executable '\(raw)' is outside this lease and the system tool directories"
                )
            }
            // Keep the requested name: some system tools choose their behavior from argv[0].
            return raw
        }
        if raw.contains("/") {
            throw WorkerDaemonError.workspaceJailViolation("Relative executable path '\(raw)' is not permitted")
        }
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let candidate = "\(dir)/\(raw)"
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        let workCandidate = try resolveJailedPath(leaseId: leaseId, rawPath: raw)
        let canonCandidate = Self.posixCanonicalPath(workCandidate)
        guard Self.isPath(canonCandidate, insideDirectory: workDir), canonCandidate != workDir else {
            throw WorkerDaemonError.workspaceJailViolation(
                "Executable '\(raw)' escapes lease workspace jail"
            )
        }
        if FileManager.default.isExecutableFile(atPath: workCandidate) {
            return workCandidate
        }
        throw WorkerDaemonError.driverError("Executable '\(raw)' not found in standard system PATH")
    }

    /// Resolves read-only Xcode application bundles (e.g., `/Applications/Xcode.app` or
    /// `/Applications/Xcode_16.2.app` pointed to by `/var/db/xcode_select_link`) strictly
    /// under `/Applications/Xcode*.app` so `swift build` / `xcodebuild` work on both
    /// standard Macs and multi-Xcode CI runners without weakening `/Users` or `/Volumes` denies.
    private static func resolvedReadOnlyXcodeAppPaths() -> [String] {
        var paths: [String] = ["/Applications/Xcode.app"]
        var candidates: [String] = []
        if let linkTarget = try? FileManager.default.destinationOfSymbolicLink(atPath: "/var/db/xcode_select_link") {
            candidates.append(linkTarget)
        }
        if let envDevDir = ProcessInfo.processInfo.environment["DEVELOPER_DIR"], !envDevDir.isEmpty {
            candidates.append(envDevDir)
        }
        for raw in candidates {
            let canon = posixCanonicalPath(raw)
            // Extract `/Applications/Xcode*.app` prefix only (never allow arbitrary /Applications/* or /Users/*).
            guard canon.hasPrefix("/Applications/Xcode") else { continue }
            guard let appRange = canon.range(of: ".app") else { continue }
            let appBundle = String(canon[..<appRange.upperBound])
            let bundleName = (appBundle as NSString).lastPathComponent
            guard appBundle.hasPrefix("/Applications/"),
                  bundleName.range(of: #"^Xcode[A-Za-z0-9._-]*\.app$"#, options: .regularExpression) != nil else {
                continue
            }
            if !paths.contains(appBundle) {
                paths.append(appBundle)
            }
        }
        return paths
    }

    /// Generates a zero-network, single-lease Seatbelt `.sb` profile for `exec` jobs:
    /// - `(deny default)` + `(deny network*)`
    /// - Read/write strictly inside this single lease directory (`leaseDir`) and `/dev/null`
    /// - Explicit denies on `/Users`, `/Volumes`, `/Applications`, `LaunchAgents`/`LaunchDaemons`
    static func generateLeaseExecSeatbeltProfile(leaseDir: String, executablePath: String) throws -> String {
        let rawLease = URL(fileURLWithPath: leaseDir).standardizedFileURL.path
        var leaseStat = stat()
        if lstat(rawLease, &leaseStat) == 0, (leaseStat.st_mode & S_IFMT) == S_IFLNK {
            throw WorkerDaemonError.workspaceJailViolation("leaseDir must not be a symbolic link")
        }
        let canonLease = posixCanonicalPath(leaseDir)
        guard canonLease != "/" else {
            throw WorkerSandboxError.invalidPath("leaseDir must not be '/'")
        }
        let canonExec = posixCanonicalPath(executablePath)
        for path in [leaseDir, canonLease, rawLease] {
            try validateProfileLiteral(path, label: "leaseDir")
        }
        for path in [executablePath, canonExec] {
            try validateProfileLiteral(path, label: "executablePath")
        }
        let xcodeAppPaths = resolvedReadOnlyXcodeAppPaths()
        let allowedExecDirs = Self.systemExecutableDirectories + xcodeAppPaths + [canonLease]
        guard allowedExecDirs.contains(where: { Self.isPath(canonExec, insideDirectory: $0) && canonExec != $0 }) else {
            throw WorkerDaemonError.workspaceJailViolation(
                "Executable '\(executablePath)' is outside this lease and the system tool directories"
            )
        }
        let xcodeSubpathRules = xcodeAppPaths.map { "    (subpath \"\($0)\")" }.joined(separator: "\n")

        var ancestors: [String] = []
        var cursor = URL(fileURLWithPath: canonLease).deletingLastPathComponent().path
        while cursor != "/" && !cursor.isEmpty {
            if cursor != "/Users" && !cursor.hasPrefix("/Users/") &&
                cursor != "/Volumes" && !cursor.hasPrefix("/Volumes/") {
                ancestors.append(cursor)
            }
            let next = URL(fileURLWithPath: cursor).deletingLastPathComponent().path
            if next == cursor { break }
            cursor = next
        }

        let staticMetadata = [
            "/", "/private", "/private/var", "/var", "/var/db", "/private/tmp", "/tmp",
            "/System", "/System/Cryptexes", "/System/Volumes", "/System/Volumes/Preboot",
            "/System/Volumes/Preboot/Cryptexes", "/usr", "/Library",
            "/Applications", "/private/etc", "/private/var/db", "/private/var/select"
        ]
        let staticSet = Set(staticMetadata)

        var lines: [String] = [
            ";; mac-runner per-lease exec Seatbelt profile",
            "(version 1)",
            "(deny default)",
            "(allow process-fork)",
            "(allow signal (target self))",
            WorkerSandbox.safeSysctlReadRules.joined(separator: "\n"),
            "(allow process-info-pidinfo (target self))",
            "(allow process-info-setcontrol (target self))",
            "(allow mach-lookup",
            "    (global-name \"com.apple.system.logger\")",
            "    (global-name \"com.apple.system.notification_center\")",
            "    (global-name \"com.apple.CoreServices.coreservicesd\")",
            "    (global-name \"com.apple.SecurityServer\")",
            "    (global-name \"com.apple.lsd.mapdb\")",
            "    (global-name \"com.apple.system.opendirectoryd.libinfo\")",
            ")",
            "(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.notification_center\"))",
            "(allow process-exec",
            "    (subpath \"/bin\")",
            "    (subpath \"/usr/bin\")",
            "    (subpath \"/usr/libexec\")",
            "    (subpath \"/System/Library\")",
            xcodeSubpathRules,
            "    (subpath \"/Library/Developer\")",
            "    (literal \"\(canonExec)\")",
            "    (subpath \"\(canonLease)\")",
            ")",
            "(allow file-read-metadata"
        ]
        for item in staticMetadata {
            lines.append("    (literal \"\(item)\")")
        }
        for item in Set(ancestors).sorted() where !staticSet.contains(item) {
            lines.append("    (literal \"\(item)\")")
        }
        lines.append(")")
        lines.append("""
        (allow file-read*
            (literal "/")
            (subpath "/System/Library")
            (subpath "/System/Cryptexes")
            (subpath "/System/Volumes/Preboot/Cryptexes")
            (subpath "/usr/lib")
            (subpath "/usr/share")
            (subpath "/bin")
            (subpath "/usr/bin")
            (subpath "/usr/libexec")
            (subpath "/Library/Apple")
            (subpath "/Library/Developer")
        \(xcodeSubpathRules)
            (literal "/var/db/xcode_select_link")
            (literal "/private/var/db/xcode_select_link")
            (subpath "/private/var/db/timezone")
            (subpath "/private/var/select")
            (literal "/dev/null")
            (literal "/dev/zero")
            (literal "/dev/random")
            (literal "/dev/urandom")
            (literal "/dev/dtracehelper")
            (literal "/private/etc/localtime")
            (literal "/private/etc/paths")
            (subpath "/private/etc/paths.d")
            (literal "/private/var/select/sh")
            (literal "/Library/Preferences/com.apple.dt.Xcode.plist")
            (subpath "/Library/Preferences/Logging")
            (literal "\(canonExec)")
        )
        (allow file-map-executable
            (subpath "/System/Library")
            (subpath "/System/Cryptexes")
            (subpath "/System/Volumes/Preboot/Cryptexes")
            (subpath "/usr/lib")
            (subpath "/Library/Apple")
            (subpath "/Library/Developer")
        \(xcodeSubpathRules)
            (subpath "/bin")
            (subpath "/usr/bin")
            (subpath "/usr/libexec")
            (literal "\(canonExec)")
            (subpath "\(canonLease)")
        )
        (allow file-read* file-write*
            (subpath "\(canonLease)")
        """)
        if canonLease != rawLease {
            lines.append("    (subpath \"\(rawLease)\")")
        }
        lines.append(")")
        // Keep the lease root and its fixed work/tmp directories immutable so an exec job cannot
        // unlink, rename, chmod, or replace them with symlinks pointing outside the lease.
        // Note: macOS Seatbelt has no separate `file-write-rename` op (rename checks
        // `file-write-unlink` + `file-write-create`); `file-write*` on the literal paths blocks
        // all mutations on those three directory entries while children under `(subpath ...)`
        // remain writable.
        lines.append("(deny file-write*")
        lines.append("    (literal \"\(canonLease)\")")
        lines.append("    (literal \"\(canonLease)/work\")")
        lines.append("    (literal \"\(canonLease)/tmp\")")
        if canonLease != rawLease {
            lines.append("    (literal \"\(rawLease)\")")
            lines.append("    (literal \"\(rawLease)/work\")")
            lines.append("    (literal \"\(rawLease)/tmp\")")
        }
        lines.append(")")
        lines.append("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\"))")
        lines.append("(deny network*)")
        lines.append("(deny file-read* file-write* (subpath \"/Users\"))")
        lines.append("(deny file-read-metadata (subpath \"/Users\"))")
        lines.append("(deny file-read* file-write* (subpath \"/Volumes\"))")
        lines.append("(deny file-write* (subpath \"/Applications\"))")
        lines.append("(deny file-write* (subpath \"/Library/LaunchDaemons\"))")
        lines.append("(deny file-write* (subpath \"/Library/LaunchAgents\"))")
        return lines.joined(separator: "\n") + "\n"
    }
}

/// Virtualization.framework driver bridge for `mac-runner worker --driver virtualization`.
/// Enforces strict userspace networking and fail-closed admission if no macOS base image is configured.
/// Supports explicit opt-in `owner_only` Interactive Desktop mode (`ownerInteractiveDesktop`) with
/// display + USB keyboard + pointer/trackpad HID while keeping `public_pool` 100% blind Tier 2 Confidential.
actor VirtualizationWorkerExecutor: WorkerJobExecuting {
    private let vmManager: MacOSVMManager
    private let baseImagePath: String?
    private let hardwareModelPath: String?
    private let auxiliaryStoragePath: String?
    let accessPolicy: WorkerAccessPolicy
    let enableInteractiveDesktop: Bool
    private let desktopController: OwnerDesktopController?
    /// Runs jobs inside the VM. Off: no worker option turns it on until it is proven on a real VM.
    nonisolated let guestJobsEnabled: Bool
    private let guestStartTimeout: Duration

    /// One lease's VM. Every `await` below lets other calls in, so each step checks `token` again.
    private struct Lease {
        enum State { case starting, ready, stopping, stuck }
        let token = UUID()
        var vmID: UUID?
        var state = State.starting
        var cancelled = false
        var guestWait: Task<Void, Error>?
    }
    private var leases: [String: Lease] = [:]
    /// Set by `cleanupAllLeases`, which ends this executor's work for good.
    private var isStopping = false
    private let relaySession: WorkerRelaySession?

    init(
        maxSlots: Int = 2,
        baseImagePath: String? = nil,
        hardwareModelPath: String? = nil,
        auxiliaryStoragePath: String? = nil,
        vmManager: MacOSVMManager? = nil,
        accessPolicy: WorkerAccessPolicy = .ownerOnly,
        enableInteractiveDesktop: Bool = false,
        desktopController: OwnerDesktopController? = nil,
        guestJobsEnabled: Bool = false,
        guestStartTimeout: Duration = .seconds(100),
        relaySession: WorkerRelaySession? = nil
    ) throws {
        if accessPolicy == .publicPool && (enableInteractiveDesktop || desktopController != nil) {
            throw OwnerDesktopError.forbiddenInPublicPool(
                "VirtualizationWorkerExecutor cannot enable interactive desktop in public_pool"
            )
        }
        guard accessPolicy != .publicPool || !guestJobsEnabled else {
            throw MacOSVMError.securityPolicyViolation("Jobs through the host-guest channel are owner_only")
        }
        if let vmManager {
            self.vmManager = vmManager
        } else if let relaySession {
            let driver = VirtualizationFrameworkVMDriver(relayFactory: { _ in try relaySession.openTransport() })
            self.vmManager = MacOSVMManager(driver: driver, maxConcurrentVMs: maxSlots)
        } else {
            self.vmManager = MacOSVMManager(maxConcurrentVMs: maxSlots)
        }
        self.relaySession = relaySession
        self.baseImagePath = baseImagePath
        self.hardwareModelPath = hardwareModelPath
        self.auxiliaryStoragePath = auxiliaryStoragePath
        self.accessPolicy = accessPolicy
        self.enableInteractiveDesktop = enableInteractiveDesktop
        self.desktopController = desktopController
        self.guestJobsEnabled = guestJobsEnabled
        self.guestStartTimeout = guestStartTimeout
    }

    var activeLeaseCount: Int {
        leases.count
    }

    /// Far above any Mac, and low enough that converting GiB to bytes cannot overflow.
    private static let maxRequestedSize = 4096

    /// VM names hold 64 characters and lease IDs up to 128, so a long ID is shortened with its hash.
    static func vmName(forLease leaseId: String) -> String {
        guard leaseId.count > 58 else { return "lease-\(leaseId)" }
        let digest = SHA256.hash(data: Data(leaseId.utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
        return "lease-\(leaseId.prefix(33))-\(digest)"
    }

    /// Selects the fail-closed `VMSecurityPolicy` for a newly provisioned VM:
    /// - `public_pool`: ALWAYS `.tier2Confidential` (zero display/HID/framebuffer).
    /// - `owner_only` + `enableInteractiveDesktop`: `.ownerInteractiveDesktop` (display + USB keyboard + pointer/trackpad).
    /// - `owner_only` without `--enable-desktop`: `.tier2Confidential`.
    nonisolated func resolvedVMSecurityPolicy() throws -> VMSecurityPolicy {
        var policy: VMSecurityPolicy = (accessPolicy == .ownerOnly && enableInteractiveDesktop)
            ? .ownerInteractiveDesktop
            : .tier2Confidential
        policy.allowGuestJobs = guestJobsEnabled
        try policy.validate(forAccessPolicy: accessPolicy)
        return policy
    }

    func execute(job: MacComputeJobView) async -> WorkerJobOutcome {
        switch job.kind {
        case "start_vm":
            guard let baseImagePath, !baseImagePath.isEmpty else {
                return .failed(
                    "Virtualization driver requires a provisioned macOS base image (or launch with --driver sandboxed-workspace for workspace-isolated execution)"
                )
            }
            do {
                let payload = try job.payload?.decodePayload(StartVMJobPayload.self)
                let leaseId = try SandboxedWorkspaceExecutor.leaseID(for: job, payloadLeaseID: payload?.leaseId)
                guard !isStopping else { return .failed("This worker is stopping") }
                guard leases[leaseId] == nil else {
                    return .failed("A VM is already running for lease '\(leaseId)'")
                }
                guard relaySession?.isActive != false else {
                    return .failed("No authenticated egress relay session is active (fail-closed)")
                }
                let vcpus = max(MacOSVMConstants.minimumVCPUs, payload?.vcpu ?? MacOSVMConstants.defaultVCPUs)
                let memoryGib = max(2, payload?.memoryGib ?? 4)
                guard vcpus <= Self.maxRequestedSize, memoryGib <= Self.maxRequestedSize else {
                    return .failed("Requested VM size is out of range")
                }
                let memBytes = UInt64(memoryGib) * 1_073_741_824
                let securityPolicy = try resolvedVMSecurityPolicy()
                let profile = VMProfile(
                    name: Self.vmName(forLease: leaseId),
                    baseImagePath: baseImagePath,
                    auxiliaryStorageTemplatePath: auxiliaryStoragePath,
                    hardwareModelPath: hardwareModelPath,
                    quota: VMQuota(vcpus: vcpus, memoryBytes: memBytes, diskBytes: HostGuardrailPolicy.defaultMaxDiskBytesPerVM),
                    securityPolicy: securityPolicy
                )
                let plan = VMDeviceLockdownPlan.plan(for: profile)
                try await start(leaseId, profile: profile, plan: plan)
                return .completed(.object([
                    "leaseId": .string(leaseId),
                    "started": .bool(true),
                    "interactiveDesktop": .bool(plan.isOwnerInteractiveDesktopReady),
                    "displayAttached": .bool(plan.attachesGraphicsFramebuffer),
                    "hidAttached": .bool(plan.attachesHIDInput)
                ]))
            } catch {
                return .failed(error.localizedDescription)
            }

        case "stop_vm", "delete_vm":
            do {
                let payload = try job.payload?.decodePayload(LifecycleVMJobPayload.self)
                let leaseId = try SandboxedWorkspaceExecutor.leaseID(for: job, payloadLeaseID: payload?.leaseId)
                try await end(leaseId)
                await desktopController?.recordVMDevicesDetached(leaseId: leaseId)
                return .completed(.object(["ok": .bool(true)]))
            } catch {
                return .failed(error.localizedDescription)
            }

        case "desktop_status", "desktop_screenshot", "desktop_input", "open_app":
            return await WorkerDesktopJobRouter.handle(
                job: job,
                accessPolicy: accessPolicy,
                desktopController: desktopController
            )

        case _ where guestJobsEnabled && GuestProtocol.jobKinds.contains(job.kind):
            do {
                let leaseId = try SandboxedWorkspaceExecutor.leaseID(for: job, payloadLeaseID: nil)
                guard let lease = leases[leaseId], lease.state == .ready, let vmID = lease.vmID else {
                    return .failed("No VM is running for lease '\(leaseId)'")
                }
                return await GuestClient.run(job, over: try await vmManager.openGuestStream(id: vmID))
            } catch {
                return .failed(error.localizedDescription)
            }

        case "exec", "write_file", "read_file":
            return .failed(
                "Guest agent RPC for '\(job.kind)' inside Virtualization.framework VMs requires guest vsock session; use --driver sandboxed-workspace for direct host-sandboxed job execution"
            )

        default:
            return .failed("Unsupported job kind '\(job.kind)'")
        }
    }

    private func start(_ leaseId: String, profile: VMProfile, plan: VMDeviceLockdownPlan) async throws {
        let lease = Lease()
        leases[leaseId] = lease
        func checkWanted() throws {
            try Task.checkCancellation()
            guard let current = leases[leaseId], current.token == lease.token, !current.cancelled else {
                throw WorkerDaemonError.driverError("The lease ended while its VM was starting")
            }
        }
        do {
            let created = try await vmManager.createVM(profile: profile, leaseID: UUID(uuidString: leaseId))
            leases[leaseId]?.vmID = created.id
            try checkWanted()
            _ = try await vmManager.startVM(namedOrID: created.id.uuidString)
            try checkWanted()
            if guestJobsEnabled {
                let wait = Task { try await self.waitForGuest(created.id) }
                leases[leaseId]?.guestWait = wait
                try await withTaskCancellationHandler { try await wait.value } onCancel: { wait.cancel() }
                try checkWanted()
            }
            await desktopController?.recordVMDevicesAttached(leaseId: leaseId, plan: plan)
            try checkWanted()
            leases[leaseId]?.state = .ready
        } catch {
            await desktopController?.recordVMDevicesDetached(leaseId: leaseId)
            // Its own task, so that cancelling the start cannot cut its cleanup short.
            await Task { try? await self.remove(leaseId, token: lease.token) }.value
            throw error
        }
    }

    /// Ends a lease in any state. A start in progress is told to stop and removes its own VM. Only the
    /// lease that exists now is ended, never a later one with the same name.
    private func end(_ leaseId: String) async throws {
        guard let token = leases[leaseId]?.token else { return }
        let deadline = ContinuousClock.now + .seconds(30)
        while let lease = leases[leaseId], lease.token == token {
            switch lease.state {
            case .ready, .stuck:
                try await remove(leaseId, token: token)
            case .starting, .stopping:
                leases[leaseId]?.cancelled = true
                lease.guestWait?.cancel()
                guard ContinuousClock.now < deadline else {
                    throw WorkerDaemonError.driverError("The VM is still starting or stopping; try again")
                }
                try await Task.sleep(for: .milliseconds(50))
            }
        }
    }

    /// Destroys the lease's VM. If that fails the lease stays, unusable, so it can be tried again.
    private func remove(_ leaseId: String, token: UUID) async throws {
        guard let lease = leases[leaseId], lease.token == token else { return }
        leases[leaseId]?.state = .stopping
        do {
            if let vmID = lease.vmID {
                do {
                    try await vmManager.destroyVM(namedOrID: vmID.uuidString, force: true)
                } catch MacOSVMError.vmNotFound {
                    // Already removed, for example with `mac-runner vm destroy`.
                }
            }
            if leases[leaseId]?.token == token { leases.removeValue(forKey: leaseId) }
        } catch {
            if leases[leaseId]?.token == token { leases[leaseId]?.state = .stuck }
            throw error
        }
    }

    private func waitForGuest(_ id: UUID) async throws {
        let deadline = ContinuousClock.now + guestStartTimeout
        while true {
            do {
                let left = ContinuousClock.now.duration(to: deadline)
                guard left > .zero else { throw GuestChannelError.timedOut }
                try await GuestClient.ping(over: try await vmManager.openGuestStream(id: id), timeout: min(.seconds(5), left))
                return
            } catch {
                try Task.checkCancellation()
                guard ContinuousClock.now + .milliseconds(500) < deadline else { throw error }
                try await Task.sleep(for: .milliseconds(500))
            }
        }
    }

    func cleanupAllLeases() async {
        isStopping = true
        // Its own tasks, so that cancelling the caller cannot cut the cleanup short.
        let ending = leases.keys.map { leaseId in
            Task {
                do { try await self.end(leaseId) } catch { try? await self.end(leaseId) }
            }
        }
        for task in ending { await task.value }
        await desktopController?.clearAllAttachedVMDevices()
    }
}

// MARK: - Live Worker Daemon

/// Live Ditto Mac Compute worker daemon (`mac-runner worker`).
///
/// Lifecycle:
/// 1. Validates `egressPolicy` (`ditto_relay` only; fail-closed rejects `direct_residential`).
/// 2. Requests single-use challenge (`POST /api/v5/mac-compute/challenge`), signs fresh
///    `HardwareAttestation` + `HostSecurityPosture`, and enrolls (`POST /api/v5/mac-compute/enroll`)
///    in `owner_only` mode by default with explicit `mac-compute-v1` consent + all 4 risk IDs.
/// 3. Activates node if registered, mints short-lived HS256 egress session
///    (`POST /api/v5/mac-compute/nodes/{node_id}/egress-session`), authenticates
///    `DittoEgressRelayClient.connectAndAuthenticate`, verifies `ping()`, attaches to
///    `UserspaceNetworkBridge` (fail-closed if unreachable/rejected), and auto-renews before expiry.
/// 4. Writes `--ready-file` JSON snapshot once enrolled & relay-authenticated.
/// 5. Sends periodic heartbeats and polls `/api/v5/mac-compute/nodes/{node_id}/jobs/poll`,
///    executing all 6 Compute Router job kinds and reporting completions.
/// 6. Gracefully drains (`POST /api/v5/mac-compute/nodes/{node_id}/drain`) and disconnects
///    the bridge + relay cleanly on `SIGINT`/`SIGTERM` or `requestStop()`.
actor WorkerDaemon {
    let config: WorkerDaemonConfig
    private let backend: MacComputeBackendClient
    private let attestationService: HardwareAttestationService
    private let executor: any WorkerJobExecuting
    private let desktopController: OwnerDesktopController?
    private let relayTLSTrustAnchors: [SecCertificate]?
    private let sn118: SN118NodeClient?
    private var sn118Report: Task<Void, Never>?
    /// Shared with the VM executor, so every VM uses this worker's authenticated relay session.
    private let vmRelaySession = WorkerRelaySession()
    private let antiTamper: any AntiTamperChecking
    private let logger: @Sendable (String) -> Void

    private var nodeId: String?
    private var ownerUserId: String?
    private var bridge: UserspaceNetworkBridge?
    private var relayClient: DittoEgressRelayClient?
    private var relayExpiresAt: Date?
    private var relayRenewAt: Date?
    private var relayRetryNotBefore: Date?
    private var relayRenewalFailureCount: Int = 0
    private var relayEgressIp: String?
    private var lastRelayRTTMs: Int?
    private var lastHeartbeatAt: Date?
    private var heartbeatRetryNotBefore: Date?
    private var heartbeatFailureCount: Int = 0
    private var isRenewingRelay = false
    private var isSendingHeartbeat = false
    private var stopRequested = false
    private var drained = false
    private var readyStatus: WorkerReadyStatus?

    init(
        config: WorkerDaemonConfig,
        executor: (any WorkerJobExecuting)? = nil,
        desktopController: OwnerDesktopController? = nil,
        attestationService: HardwareAttestationService? = nil,
        antiTamper: any AntiTamperChecking = AntiTamperGuard(),
        logger: @escaping @Sendable (String) -> Void = { line in
            if let data = (line + "\n").data(using: .utf8) {
                FileHandle.standardError.write(data)
            }
        }
    ) throws {
        try config.egressPolicy.validateForCurrentRuntime()
        guard !config.apiToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw WorkerDaemonError.missingAPIToken
        }
        if config.enableDesktop && config.accessPolicy != .ownerOnly {
            throw OwnerDesktopError.forbiddenInPublicPool(
                "WorkerDaemon cannot start with enableDesktop == true under access_policy='\(config.accessPolicy.rawValue)'"
            )
        }
        if config.accessPolicy == .publicPool && desktopController != nil {
            throw OwnerDesktopError.forbiddenInPublicPool(
                "WorkerDaemon cannot attach OwnerDesktopController under public_pool"
            )
        }

        guard config.accessPolicy != .publicPool || config.driver == .virtualization else {
            throw WorkerDaemonError.driverError(Self.publicPoolDriverMessage)
        }

        guard config.egressPolicy != .noNetwork
            || (config.accessPolicy == .ownerOnly && config.driver == .sandboxedWorkspace
                && !config.enableDesktop && !config.selfTestRelay) else {
            throw WorkerDaemonError.driverError(Self.noNetworkPolicyMessage)
        }

        self.config = config
        guard Self.isAllowedBackend(config.backendURL, accessPolicy: config.accessPolicy) else {
            throw WorkerDaemonError.invalidBackendURL(
                "'\(config.backendURL.absoluteString)' must use https (http only on loopback, and never with public_pool)"
            )
        }
        // On a public worker the Mac's owner is not the renter, so a certificate the owner trusts must
        // not be able to stand in for Ditto's servers.
        let publicPoolRoots = config.accessPolicy == .publicPool ? try SystemTrust.rootCertificates() : nil
        self.backend = MacComputeBackendClient(
            baseURL: config.backendURL, apiToken: config.apiToken, trustAnchors: publicPoolRoots
        )
        self.antiTamper = antiTamper

        let attestDir = config.attestationStorageDirectory
            ?? Self.defaultAttestationDirectory(leaseRoot: config.leaseRoot)
        let legacyKeyDir = URL(fileURLWithPath: config.leaseRoot, isDirectory: true)
            .appendingPathComponent(".attestation")
        if attestDir.standardizedFileURL.path != legacyKeyDir.standardizedFileURL.path {
            // Earlier versions kept the identity key inside the lease root, where jobs could read it.
            // Delete it rather than migrate it: a key that may have been copied must not stay in use.
            try? FileManager.default.removeItem(at: legacyKeyDir)
        }
        self.attestationService = attestationService ?? HardwareAttestationService(
            storageDirectory: attestDir,
            forceSoftwareFallback: config.allowDevAttestation
        )

        let identity = self.attestationService
        if let sn118Hotkey = config.sn118Hotkey {
            guard SN118NodeClient.isValidHotkey(sn118Hotkey) else {
                throw WorkerDaemonError.driverError("SN118 hotkey must be a valid SS58 base58 address")
            }
            guard Self.isAllowedBackend(config.sn118BaseURL, accessPolicy: config.accessPolicy) else {
                throw WorkerDaemonError.invalidBackendURL(
                    "'\(config.sn118BaseURL.absoluteString)' must use https (http only on loopback, and never with public_pool)"
                )
            }
            self.sn118 = SN118NodeClient(
                baseURL: config.sn118BaseURL,
                hotkey: sn118Hotkey,
                attestationService: identity,
                trustAnchors: publicPoolRoots,
                allowPlaintextLoopback: config.accessPolicy == .ownerOnly
            )
        } else {
            self.sn118 = nil
        }

        if let caPath = config.relayTLSCACertPath {
            if config.accessPolicy == .publicPool {
                throw WorkerDaemonError.driverError("--relay-ca-cert is not permitted with --access-policy public_pool")
            }
            self.relayTLSTrustAnchors = try DittoEgressRelayClient.loadCertificates(fromPEMOrDERFileAt: caPath)
        } else {
            self.relayTLSTrustAnchors = publicPoolRoots
        }

        let resolvedDesktopController: OwnerDesktopController?
        if let desktopController {
            resolvedDesktopController = desktopController
        } else if config.enableDesktop {
            let desktopConfig = OwnerDesktopConfig(
                accessPolicy: config.accessPolicy,
                enabled: true,
                bindHost: OwnerDesktopConfig.loopbackHost,
                tunnelPort: config.desktopTunnelPort
            )
            resolvedDesktopController = try OwnerDesktopController(
                config: desktopConfig,
                vmBaseImageConfigured: config.vmBaseImagePath != nil
            )
        } else {
            resolvedDesktopController = nil
        }
        self.desktopController = resolvedDesktopController

        if let executor {
            self.executor = executor
        } else {
            switch config.driver {
            case .sandboxedWorkspace:
                self.executor = try SandboxedWorkspaceExecutor(
                    leaseRoot: config.leaseRoot,
                    maxSlots: config.maxSlots,
                    enforceSeatbeltOnExec: true,
                    accessPolicy: config.accessPolicy,
                    desktopController: resolvedDesktopController
                )
            case .virtualization:
                self.executor = try VirtualizationWorkerExecutor(
                    maxSlots: config.maxSlots,
                    baseImagePath: config.vmBaseImagePath,
                    hardwareModelPath: config.vmHardwareModelPath,
                    auxiliaryStoragePath: config.vmAuxStoragePath,
                    accessPolicy: config.accessPolicy,
                    enableInteractiveDesktop: config.enableDesktop,
                    desktopController: resolvedDesktopController,
                    relaySession: vmRelaySession
                )
            }
        }

        self.logger = logger
    }

    static func isAllowedBackend(_ url: URL, accessPolicy: WorkerAccessPolicy) -> Bool {
        switch url.scheme?.lowercased() {
        case "https": return true
        case "http": return accessPolicy == .ownerOnly && ["127.0.0.1", "::1", "[::1]", "localhost"].contains(url.host?.lowercased() ?? "")
        default: return false
        }
    }

    static let publicPoolDriverMessage =
        "--access-policy public_pool requires --driver virtualization (sandboxed-workspace has no VM isolation between tenants)"

    static let noNetworkPolicyMessage =
        "--egress-policy none requires --access-policy owner_only and --driver sandboxed-workspace, without --enable-desktop or --self-test-relay"

    /// Why this worker must refuse `job`, or `nil` when it may run.
    /// Every worker refuses jobs addressed to a different `nodeId`; `owner_only` workers also
    /// verify the requester matches the Mac's owner.
    static func ownerOnlyRefusal(
        for job: MacComputeJobView,
        nodeId: String,
        ownerUserId: String?,
        accessPolicy: WorkerAccessPolicy
    ) -> String? {
        guard job.nodeId == nodeId else {
            return "Refused: this job was issued for a different node"
        }
        guard accessPolicy == .ownerOnly else { return nil }
        guard let ownerUserId, !ownerUserId.isEmpty else {
            return "Refused: the backend did not say which account owns this Mac"
        }
        // The backend withholds the account when a lease no longer belongs to the owner, but its
        // files must still go.
        if job.requester == nil, ["stop_vm", "delete_vm"].contains(job.kind) { return nil }
        guard let requester = job.requester else {
            return "Refused: the job does not say which account requested it"
        }
        guard requester.scope == "personal" else {
            return "Refused: this Mac does not run jobs for shared company accounts"
        }
        guard requester.userId == ownerUserId else {
            return "Refused: this Mac only runs jobs for the account that owns it"
        }
        return nil
    }

    /// The node identity key lives beside the lease root, never inside it.
    static func defaultAttestationDirectory(leaseRoot: String) -> URL {
        let root = URL(fileURLWithPath: leaseRoot, isDirectory: true).standardizedFileURL
        return root.deletingLastPathComponent()
            .appendingPathComponent(root.lastPathComponent + "-attestation", isDirectory: true)
    }

    var currentNodeId: String? { nodeId }
    var currentReadyStatus: WorkerReadyStatus? { readyStatus }
    var isRelayConnected: Bool { bridge?.isRelayConfiguredAndConnected == true }
    private var isStopRequested: Bool { stopRequested }

    func requestStop() {
        stopRequested = true
    }

    /// Runs the full worker lifecycle (enroll → relay auth → ready → heartbeat + job poll loop → graceful drain).
    @discardableResult
    func run() async throws -> WorkerReadyStatus {
        // 1. Validate fail-closed egress policy before any network activity.
        // 1. Fail-closed egress policy & explicit operator consent checks before any network I/O.
        try config.egressPolicy.validateForCurrentRuntime()
        guard let operatorConsent = config.operatorConsent, operatorConsent.isComplete else {
            throw WorkerDaemonError.operatorConsentRequired(
                "Pass --accept-compute-risks (or supply complete consent for \(MacComputeConsentInput.currentConsentVersion)) acknowledging: \(MacComputeConsentInput.requiredRiskIDs.joined(separator: ", "))"
            )
        }

        // Ensure lease root exists with 0700 permissions.
        try FileManager.default.createDirectory(
            atPath: config.leaseRoot,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        // 2. Request fresh single-use attestation challenge from backend.
        let challengeResp = try await backend.requestChallenge()
        let challenge = challengeResp.challenge.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !challenge.isEmpty else {
            throw WorkerDaemonError.decodingError(path: "/api/v5/mac-compute/challenge", detail: "Empty challenge")
        }

        // 3. Collect live capabilities + HostSecurityVerifier posture and sign AttestationReport.
        let (capabilities, posture, report) = try buildAttestation(challenge: challenge, activeSlots: 0)

        let enrollReq = MacComputeEnrollRequest(
            challenge: challenge,
            accessPolicy: config.accessPolicy.rawValue,
            egressPolicy: config.egressPolicy.rawValue,
            userspaceNetworkIsolated: posture.userspaceNetworkIsolated,
            egressRelayEnforced: posture.egressRelayEnforced,
            seatbeltSandboxActive: posture.seatbeltSandboxActive,
            unprivilegedWorkerUser: posture.unprivilegedWorkerUser,
            consent: operatorConsent,
            hardware: MacComputeHardwareInfo.from(
                capabilities: capabilities,
                maxSlots: config.maxSlots,
                activeSlots: 0
            ),
            attestation: report
        )

        let enrollResp = try await backend.enroll(enrollReq)
        let enrolledNodeId = enrollResp.node.id.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !enrolledNodeId.isEmpty else {
            throw WorkerDaemonError.decodingError(path: "/api/v5/mac-compute/enroll", detail: "Empty node.id")
        }
        self.nodeId = enrolledNodeId
        self.ownerUserId = enrollResp.node.ownerUserId?.trimmingCharacters(in: .whitespacesAndNewlines)
        logger("[mac-runner worker] enrolled nodeId=\(enrolledNodeId) accessPolicy=\(enrollResp.node.accessPolicy ?? config.accessPolicy.rawValue)")

        // Refuse before going active if the backend did not confirm our policies and the owner.
        do {
            try checkEnrollment(enrollResp.node)
        } catch {
            await shutdown(reason: "enrollment_policy_mismatch")
            throw error
        }

        // If backend starts newly enrolled nodes in `registered` status, send an immediate
        // activation heartbeat so `/egress-session` and `/jobs/poll` see `status == "active"`.
        if enrollResp.node.status?.lowercased() != "active" {
            try await sendHeartbeat(nodeId: enrolledNodeId, posture: posture)
        }

        // 4. Bootstrap authenticated Ditto Egress Relay session + verify ping() (fail-closed!).
        // With `egress_policy == none` jobs have no network, so there is nothing to relay.
        do {
            if usesRelay {
                try await establishAuthenticatedRelaySession(nodeId: enrolledNodeId)
            }
        } catch {
            // Clean up any partial state and fail closed.
            await teardownTransport()
            throw error
        }

        // 4c. If explicit opt-in `owner_only` Interactive Desktop is enabled, start the
        // authenticated loopback-only (127.0.0.1) desktop tunnel after relay authentication.
        var desktopTunnelPort: UInt16?
        if config.enableDesktop, let desktopController {
            await desktopController.setRelayAuthenticated(bridge?.isRelayConfiguredAndConnected == true)
            do {
                let boundPort = try await desktopController.startLoopbackTunnel(authToken: config.apiToken)
                desktopTunnelPort = boundPort
                logger("[mac-runner worker] owner_only interactive desktop tunnel bound to 127.0.0.1:\(boundPort) (authenticated, loopback-only)")
            } catch {
                await teardownTransport()
                throw error
            }
        }

        let ready = WorkerReadyStatus(
            nodeId: enrolledNodeId,
            accessPolicy: config.accessPolicy.rawValue,
            egressPolicy: config.egressPolicy.rawValue,
            relayConnected: bridge?.isRelayConfiguredAndConnected == true,
            relayEgressIp: relayEgressIp,
            sandboxed: WorkerSandbox.isCurrentProcessSandboxed(),
            desktopEnabled: config.enableDesktop,
            desktopTunnelPort: desktopTunnelPort,
            pid: getpid()
        )
        self.readyStatus = ready

        if let readyFilePath = config.readyFilePath {
            try writeReadyFile(ready, to: readyFilePath)
        }

        // Emit an initial active heartbeat carrying the live relay RTT.
        do {
            try await sendHeartbeat(nodeId: enrolledNodeId, posture: posture)
        } catch {
            recordHeartbeatFailure(error)
        }

        // Optional one-shot self-test mode: verify relay + write ready file + drain cleanly.
        if config.selfTestRelay {
            await shutdown(reason: "self_test_complete")
            return ready
        }

        // 5. Run independent maintenance (heartbeats + egress relay renewal) concurrently
        // so long-running jobs never starve heartbeats or let relay sessions expire.
        let maintenanceSleepNs: UInt64 = min(
            max(UInt64(config.pollIntervalMs) * 1_000_000, 50_000_000),
            250_000_000
        )
        let maintenanceTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: maintenanceSleepNs)
                if Task.isCancelled { break }
                guard let self else { break }
                if await self.isStopRequested { break }
                await self.performMaintenanceTick(nodeId: enrolledNodeId)
            }
        }
        defer {
            maintenanceTask.cancel()
        }

        // Main job poll loop.
        let pollNs = UInt64(config.pollIntervalMs) * 1_000_000
        var pollRateLimitStreak = 0
        while !stopRequested && !Task.isCancelled {
            await performMaintenanceTick(nodeId: enrolledNodeId)

            // Poll only while the relay is connected, unless jobs have no network (fail-closed).
            var nextSleepNs = pollNs
            if !usesRelay || bridge?.isRelayConfiguredAndConnected == true {
                do {
                    if let job = try await backend.pollJob(nodeId: enrolledNodeId) {
                        pollRateLimitStreak = 0
                        let outcome: WorkerJobOutcome
                        if let refusal = Self.ownerOnlyRefusal(
                            for: job,
                            nodeId: enrolledNodeId,
                            ownerUserId: ownerUserId,
                            accessPolicy: config.accessPolicy
                        ) {
                            logger("[mac-runner worker] \(refusal) (job \(job.id))")
                            outcome = .failed(refusal)
                        } else {
                            outcome = await executor.execute(job: job)
                        }
                        let completeReq = MacComputeCompleteJobRequest(
                            status: outcome.status,
                            error: outcome.error,
                            result: outcome.result
                        )
                        try await backend.completeJob(
                            nodeId: enrolledNodeId,
                            jobId: job.id,
                            request: completeReq
                        )
                        // Immediately check for another queued job without waiting a full poll interval.
                        continue
                    } else {
                        pollRateLimitStreak = 0
                    }
                } catch let WorkerDaemonError.httpError(statusCode, path, message, retryAfterSeconds) {
                    if statusCode == 429 {
                        pollRateLimitStreak = min(pollRateLimitStreak + 1, 4)
                        let baseBackoffNs: UInt64 = 1_000_000_000 // 1s, 2s, 4s, 8s bounded backoff
                        let expBackoffNs = min(baseBackoffNs << UInt64(pollRateLimitStreak - 1), 8_000_000_000)
                        let headerBackoffNs = retryAfterSeconds.map { UInt64(min(max($0, 1.0), 15.0) * 1_000_000_000) } ?? 0
                        nextSleepNs = max(pollNs, max(expBackoffNs, headerBackoffNs))
                        logger("[mac-runner worker] poll/complete rate-limited (HTTP 429 on \(path)), backing off \(nextSleepNs / 1_000_000)ms: \(message)")
                    } else {
                        pollRateLimitStreak = 0
                        logger("[mac-runner worker] poll/complete warning: HTTP \(statusCode) on \(path): \(message)")
                    }
                } catch {
                    pollRateLimitStreak = 0
                    logger("[mac-runner worker] poll/complete warning: \(error.localizedDescription)")
                }
            }

            await sleepInterruptible(nanoseconds: nextSleepNs)
        }

        // Stop background maintenance before draining so no post-drain heartbeat or renewal races shutdown.
        maintenanceTask.cancel()
        _ = await maintenanceTask.value

        // 6. Graceful shutdown: drain node + disconnect bridge & relay cleanly.
        await shutdown(reason: "worker_shutdown")
        return ready
    }

    /// Sleeps in short slices so `requestStop()` / `SIGTERM` wakes graceful drain promptly
    /// even when backing off from HTTP 429 rate limits.
    private func sleepInterruptible(nanoseconds totalNs: UInt64) async {
        let sliceNs: UInt64 = 50_000_000 // 50ms
        var remaining = totalNs
        while remaining > 0 && !stopRequested && !Task.isCancelled {
            let chunk = min(remaining, sliceNs)
            try? await Task.sleep(nanoseconds: chunk)
            remaining -= chunk
        }
    }

    /// Gracefully drains the enrolled node on the backend and disconnects the userspace bridge & relay.
    func shutdown(reason: String = "worker_shutdown") async {
        stopRequested = true
        sn118Report?.cancel()
        if !drained, let activeNodeId = nodeId {
            drained = true
            do {
                _ = try await backend.drain(nodeId: activeNodeId, reason: reason)
                logger("[mac-runner worker] drained nodeId=\(activeNodeId) reason=\(reason)")
            } catch {
                logger("[mac-runner worker] drain warning for nodeId=\(activeNodeId): \(error.localizedDescription)")
            }
        }
        await executor.cleanupAllLeases()
        await teardownTransport()
        await leaveSN118()
    }

    /// Tells SN118 this Mac is going away, after everything that matters is done and for at most
    /// three seconds.
    private func leaveSN118() async {
        await sn118Report?.value
        // An earlier run may have listed this Mac, so say goodbye even if this run never registered.
        guard let sn118, readyStatus != nil, !config.selfTestRelay else { return }
        let maxSlots = config.maxSlots
        let farewell = Task { try await sn118.heartbeat(availableSlots: 0, maxSlots: maxSlots, draining: true) }
        let limit = Task {
            try await Task.sleep(nanoseconds: 3_000_000_000)
            farewell.cancel()
        }
        defer { limit.cancel() }
        do {
            try await farewell.value
        } catch {
            logger("[mac-runner worker] SN118 drain warning: \(error.localizedDescription)")
        }
    }

    /// SN118 only lists this Mac, so reports run on their own, one at a time, and nothing waits
    /// for them. They start once the worker is ready for jobs.
    private func startSN118Report(activeSlots: Int) {
        guard sn118 != nil, sn118Report == nil, readyStatus != nil, !stopRequested, !config.selfTestRelay else { return }
        sn118Report = Task {
            await reportToSN118(activeSlots: activeSlots)
            sn118Report = nil
        }
    }

    private func reportToSN118(activeSlots: Int) async {
        guard let sn118 else { return }
        let availableSlots = config.maxSlots - activeSlots
        do {
            if await !sn118.isRegistered {
                let capabilities = HardwareProbeService.collectCapabilities(
                    activeVMSlots: activeSlots,
                    configuredMaxVMSlots: config.maxSlots,
                    operatingMode: .dedicated
                )
                try await sn118.register(
                    capabilities: capabilities,
                    availableSlots: availableSlots,
                    maxSlots: config.maxSlots
                ) { challenge in
                    try await self.buildAttestation(challenge: challenge, activeSlots: activeSlots).2
                }
                logger("[mac-runner worker] listed on SN118")
            }
            try await sn118.heartbeat(availableSlots: availableSlots, maxSlots: config.maxSlots)
        } catch {
            logger("[mac-runner worker] SN118 warning: \(error.localizedDescription)")
        }
    }

    private func checkEnrollment(_ node: MacComputeNodeView) throws {
        let assignedAccess = node.accessPolicy ?? "unstated"
        guard assignedAccess == config.accessPolicy.rawValue else {
            let detail = "Backend enrollment assigned access_policy='\(assignedAccess)' (expected '\(config.accessPolicy.rawValue)')"
            if config.enableDesktop || desktopController != nil {
                throw OwnerDesktopError.forbiddenInPublicPool("\(detail); refusing to enable interactive desktop")
            }
            throw WorkerDaemonError.driverError("\(detail); refusing to proceed")
        }
        let assignedEgress = node.egressPolicy ?? "unstated"
        guard assignedEgress == config.egressPolicy.rawValue else {
            throw WorkerDaemonError.driverError(
                "Backend enrollment assigned egress_policy='\(assignedEgress)' (expected '\(config.egressPolicy.rawValue)'); refusing to proceed"
            )
        }
        guard config.accessPolicy != .ownerOnly || ownerUserId?.isEmpty == false else {
            throw WorkerDaemonError.driverError("Backend did not say which account owns this node; refusing to proceed")
        }
    }

    // MARK: - Attestation & Posture

    /// Where this worker's jobs run. The virtualization driver can boot a VM but has no channel to
    /// run a job inside it, so it claims no isolation until it does.
    var jobIsolation: JobIsolation {
        if config.enableDesktop { return .ownerDesktop }
        switch config.driver {
        case .sandboxedWorkspace: return .osSandbox
        case .virtualization: return .noJobs
        }
    }

    private var usesRelay: Bool { config.egressPolicy != .noNetwork }

    /// Claims VM lockdown and userspace networking only when jobs really run inside VMs.
    func collectLivePosture() -> HostSecurityPosture {
        let runsInVMs = jobIsolation == .virtualMachine
        let policy = VMNetworkPolicy(
            mode: usesRelay ? .egressTunnel : .none,
            egressTunnel: usesRelay ? .defaultDittoRelay : nil,
            useUserspaceBridge: runsInVMs,
            egressPolicy: config.egressPolicy
        )
        return HostSecurityVerifier.collectPosture(
            attestationService: attestationService,
            antiTamper: antiTamper,
            enforceDenyAttach: config.accessPolicy == .publicPool,
            jobIsolation: jobIsolation,
            networkPolicy: policy
        )
    }

    private func buildAttestation(
        challenge: String,
        activeSlots: Int
    ) throws -> (HostCapabilities, HostSecurityPosture, AttestationReport) {
        let capabilities = HardwareProbeService.collectCapabilities(
            activeVMSlots: activeSlots,
            configuredMaxVMSlots: config.maxSlots,
            operatingMode: .dedicated
        )
        let posture = collectLivePosture()
        let report = try attestationService.attest(
            capabilities: capabilities,
            benchmark: nil,
            challengeNonce: challenge,
            hostSecurityPosture: posture,
            securityTier: posture.highestEligibleTier,
            devOverride: config.allowDevAttestation
        )
        return (capabilities, posture, report)
    }

    // MARK: - Background Maintenance (Relay Renewal + Heartbeat)

    private func performMaintenanceTick(nodeId: String) async {
        guard !stopRequested && !Task.isCancelled else { return }
        if config.accessPolicy == .publicPool, antiTamper.isDebuggerAttached() {
            logger("[mac-runner worker] a debugger is attached; stopping all renter VMs and the worker")
            stopRequested = true
            await executor.cleanupAllLeases()
            return
        }
        await performRelayRenewalIfNeeded(nodeId: nodeId)
        guard !stopRequested && !Task.isCancelled else { return }
        await performHeartbeatIfNeeded(nodeId: nodeId)
    }

    private func performRelayRenewalIfNeeded(nodeId: String) async {
        guard usesRelay, !isRenewingRelay, !stopRequested, !Task.isCancelled, shouldRenewRelaySession() else {
            return
        }
        isRenewingRelay = true
        defer { isRenewingRelay = false }

        do {
            try await establishAuthenticatedRelaySession(nodeId: nodeId)
        } catch {
            // Fail closed: detach bridge & drop client so guest frames drop until re-authenticated,
            // and enforce bounded exponential backoff so degraded backends are not hammered every poll.
            relayRenewalFailureCount = min(relayRenewalFailureCount + 1, 7)
            let backoffSeconds = min(pow(2.0, Double(relayRenewalFailureCount - 1)), 60.0)
            relayRetryNotBefore = Date().addingTimeInterval(backoffSeconds)
            logger("[mac-runner worker] egress relay renewal failed (fail-closed; retry in \(Int(backoffSeconds))s): \(error.localizedDescription)")
            bridge?.attachRelay(nil)
            vmRelaySession.clear()
            relayClient?.disconnect()
            relayClient = nil
        }
    }

    private func performHeartbeatIfNeeded(nodeId: String) async {
        guard !isSendingHeartbeat, !stopRequested, !Task.isCancelled, shouldSendHeartbeat() else {
            return
        }
        isSendingHeartbeat = true
        defer { isSendingHeartbeat = false }

        let currentPosture = collectLivePosture()
        do {
            try await sendHeartbeat(nodeId: nodeId, posture: currentPosture)
        } catch {
            recordHeartbeatFailure(error)
        }
    }

    private func recordHeartbeatFailure(_ error: Error) {
        heartbeatFailureCount = min(heartbeatFailureCount + 1, 7)
        let maxBackoff = Double(max(config.heartbeatIntervalSec, 60))
        let backoffSeconds = min(pow(2.0, Double(heartbeatFailureCount - 1)), maxBackoff)
        heartbeatRetryNotBefore = Date().addingTimeInterval(backoffSeconds)
        logger("[mac-runner worker] heartbeat warning (retry in \(Int(backoffSeconds))s): \(error.localizedDescription)")
    }

    // MARK: - Egress Relay Session & Renewal

    private func shouldRenewRelaySession(now: Date = Date()) -> Bool {
        if let retryAt = relayRetryNotBefore, now < retryAt {
            return false
        }
        guard let client = relayClient, client.isConnected, client.isAuthenticated else {
            return true
        }
        guard let renewAt = relayRenewAt else {
            return true
        }
        return now >= renewAt
    }

    private func establishAuthenticatedRelaySession(nodeId: String) async throws {
        let session = try await backend.createEgressSession(nodeId: nodeId)
        guard session.nodeId == nodeId else {
            throw WorkerDaemonError.egressSessionUnavailable("The session was issued to another node")
        }
        let parsedEndpoint: ParsedRelayEndpoint
        do {
            parsedEndpoint = try DittoEgressRelayClient.parseEndpoint(session.relayEndpoint)
        } catch {
            throw WorkerDaemonError.egressSessionUnavailable("Invalid relayEndpoint '\(session.relayEndpoint)'")
        }
        guard parsedEndpoint.scheme != .tcp else {
            throw WorkerDaemonError.egressSessionUnavailable(
                "Refusing plaintext tcp:// relayEndpoint '\(session.relayEndpoint)'; TLS is required for authenticated sessions"
            )
        }

        let client = DittoEgressRelayClient(
            endpoint: session.relayEndpoint,
            tlsTrustAnchors: relayTLSTrustAnchors
        )
        let authResult: EgressRelayAuthResult
        let pong: EgressRelayPong
        let rttMs: Int

        do {
            authResult = try client.connectAndAuthenticate(
                sessionToken: session.sessionToken,
                timeoutSeconds: config.relayTimeoutSeconds
            )
            guard authResult.nodeId == nodeId else {
                throw EgressRelayError.authenticationFailed(
                    "Relay authenticated nodeId '\(authResult.nodeId)' instead of expected '\(nodeId)'"
                )
            }
            guard authResult.expiresAt > 0,
                  Date(timeIntervalSince1970: TimeInterval(authResult.expiresAt)) > Date() else {
                throw EgressRelayError.authenticationFailed(
                    "Relay returned an already-expired egress session (expiresAt=\(authResult.expiresAt))"
                )
            }
            let pingStart = ContinuousClock.now
            pong = try client.ping(timeoutSeconds: config.relayTimeoutSeconds)
            guard pong.nodeId == nodeId else {
                throw EgressRelayError.protocolError(
                    "Relay pong nodeId '\(pong.nodeId)' instead of expected '\(nodeId)'"
                )
            }
            let pingElapsed = pingStart.duration(to: ContinuousClock.now)
            rttMs = max(
                1,
                Int(pingElapsed.components.seconds) * 1000
                    + Int(pingElapsed.components.attoseconds / 1_000_000_000_000_000)
            )
        } catch {
            client.disconnect()
            throw WorkerDaemonError.relayHandshakeFailed(error.localizedDescription)
        }

        guard !stopRequested && !Task.isCancelled else {
            client.disconnect()
            return
        }

        let previousRelay = self.relayClient
        if let existingBridge = self.bridge {
            existingBridge.attachRelay(client)
        } else {
            let newBridge = try UserspaceNetworkBridge(
                config: UserspaceNetworkBridgeConfig(egressPolicy: config.egressPolicy),
                relay: client
            )
            try newBridge.start()
            self.bridge = newBridge
        }

        self.relayClient = client
        if let previousRelay, previousRelay !== client {
            previousRelay.disconnect()
        }
        let now = Date()
        let sessionExpiry = session.parsedExpiryDate(now: now)
        let authExpiry = authResult.expiresAt > 0
            ? Date(timeIntervalSince1970: TimeInterval(authResult.expiresAt))
            : sessionExpiry
        let effectiveExpiry = min(sessionExpiry, authExpiry)
        let remaining = effectiveExpiry.timeIntervalSince(now)
        let renewMargin = min(60.0, max(1.0, remaining * 0.2))
        vmRelaySession.update(WorkerRelaySession.Credentials(
            endpoint: session.relayEndpoint,
            sessionToken: session.sessionToken,
            expiresAt: effectiveExpiry,
            trustAnchors: relayTLSTrustAnchors,
            timeoutSeconds: config.relayTimeoutSeconds,
            expectedNodeId: nodeId
        ))
        self.relayExpiresAt = effectiveExpiry
        self.relayRenewAt = effectiveExpiry.addingTimeInterval(-renewMargin)
        self.relayRenewalFailureCount = 0
        self.relayRetryNotBefore = nil
        self.relayEgressIp = pong.egressIp ?? authResult.egressIp
        self.lastRelayRTTMs = rttMs

        logger("[mac-runner worker] relay authenticated (TLS) endpoint=\(parsedEndpoint.hostPort) egressIp=\(relayEgressIp ?? "unknown") rttMs=\(rttMs)")
    }

    private func teardownTransport() async {
        vmRelaySession.clear()
        if let activeBridge = bridge {
            activeBridge.stop()
            bridge = nil
        }
        if let activeRelay = relayClient {
            activeRelay.disconnect()
            relayClient = nil
        }
        if let desktopController {
            await desktopController.setRelayAuthenticated(false)
            await desktopController.stopLoopbackTunnel()
        }
    }

    // MARK: - Heartbeat

    private func shouldSendHeartbeat(now: Date = Date()) -> Bool {
        if let retryAt = heartbeatRetryNotBefore, now < retryAt {
            return false
        }
        guard let last = lastHeartbeatAt else { return true }
        return now.timeIntervalSince(last) >= TimeInterval(config.heartbeatIntervalSec)
    }

    private func sendHeartbeat(nodeId: String, posture: HostSecurityPosture) async throws {
        let activeSlots = await executor.activeLeaseCount
        let availableSlots = max(0, config.maxSlots - activeSlots)
        let capabilities = HardwareProbeService.collectCapabilities(
            activeVMSlots: activeSlots,
            configuredMaxVMSlots: config.maxSlots,
            operatingMode: .dedicated
        )
        let req = MacComputeHeartbeatRequest(
            nodeId: nodeId,
            status: "active",
            maxVmSlots: config.maxSlots,
            activeVmSlots: activeSlots,
            availableVmSlots: availableSlots,
            networkRttMs: lastRelayRTTMs,
            userspaceNetworkIsolated: posture.userspaceNetworkIsolated,
            egressRelayEnforced: posture.egressRelayEnforced,
            seatbeltSandboxActive: posture.seatbeltSandboxActive,
            unprivilegedWorkerUser: posture.unprivilegedWorkerUser,
            accessPolicy: config.accessPolicy.rawValue,
            egressPolicy: config.egressPolicy.rawValue,
            hardware: MacComputeHardwareInfo.from(
                capabilities: capabilities,
                maxSlots: config.maxSlots,
                activeSlots: activeSlots
            ),
            challenge: nil,
            attestation: nil
        )
        try await backend.heartbeat(req)
        lastHeartbeatAt = Date()
        heartbeatFailureCount = 0
        heartbeatRetryNotBefore = nil
        startSN118Report(activeSlots: activeSlots)
    }

    // MARK: - Ready File

    private func writeReadyFile(_ status: WorkerReadyStatus, to path: String) throws {
        let parent = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(status)
        // Renamed into place so a watcher never reads partial JSON. The temporary name is fixed
        // because --sandbox allows only these two exact paths.
        let staging = WorkerSandbox.readyFileStagingPath(for: path)
        unlink(staging)
        let fd = Darwin.open(staging, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw WorkerDaemonError.driverError("Failed to write --ready-file '\(path)' (errno \(errno))")
        }
        do {
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            try handle.write(contentsOf: data)
            try handle.close()
            guard rename(staging, path) == 0 else {
                throw WorkerDaemonError.driverError("Failed to publish --ready-file '\(path)' (errno \(errno))")
            }
        } catch {
            unlink(staging)
            throw error
        }
    }
}
