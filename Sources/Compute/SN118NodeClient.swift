import CryptoKit
import Foundation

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
/// it never holds the Ditto API token.
actor SN118NodeClient {
    static let defaultBaseURL = URL(string: "https://api.dittobench.ai")!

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
    private let session: URLSession
    private var lastSequence: Int64 = 0
    private(set) var isRegistered = false

    init(baseURL: URL = SN118NodeClient.defaultBaseURL, hotkey: String, attestationService: HardwareAttestationService) {
        self.baseURL = baseURL
        self.hotkey = hotkey
        self.attestationService = attestationService
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        session = URLSession(configuration: configuration)
    }

    deinit {
        session.invalidateAndCancel()
    }

    /// SS58 hotkeys are base58, so this also keeps line breaks out of the signed message.
    static func isValidHotkey(_ value: String) -> Bool {
        value.range(of: "^[1-9A-HJ-NP-Za-km-z]{40,60}$", options: .regularExpression) != nil
    }

    func register(
        capabilities: HostCapabilities,
        maxSlots: Int,
        attest: @Sendable (_ challenge: String) async throws -> AttestationReport
    ) async throws {
        let issued = try await post("challenge", ChallengeRequest(miner_hotkey: hotkey))
        let challenge = try JSONDecoder().decode(ChallengeResponse.self, from: issued).challenge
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
                available_vm_slots: maxSlots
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
            throw error
        }
    }

    func signedHeartbeat(
        availableSlots: Int,
        maxSlots: Int,
        draining: Bool = false,
        now: Date = Date()
    ) throws -> SN118Heartbeat {
        lastSequence = max(lastSequence + 1, Int64(now.timeIntervalSince1970 * 1000))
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
        var request = URLRequest(url: baseURL.appendingPathComponent(path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        request.httpBody = try encoder.encode(body)
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200...299).contains(status) else {
            throw WorkerDaemonError.httpError(
                statusCode: status,
                path: path,
                message: String(decoding: data.prefix(512), as: UTF8.self)
            )
        }
        return data
    }
}
