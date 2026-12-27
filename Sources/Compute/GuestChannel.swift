import Darwin
import Foundation

/// Runs worker jobs inside a macOS VM.
///
/// The host opens one virtio-socket connection per job, sends the job, and reads one reply. The
/// guest helper (`mac-runner guest-agent`) runs the job and answers. Each message is a 4-byte
/// big-endian length followed by JSON.
///
/// The two sides do not trust each other. The host bounds how much it reads and how long it waits,
/// and never acts on anything the guest says beyond passing the result back to the renter. The
/// guest accepts connections only from the host.
enum GuestChannelError: LocalizedError, Equatable {
    case unavailable(String)
    case closed
    case timedOut
    case frameTooLarge(Int)
    case malformed(String)
    case notInVirtualMachine

    var errorDescription: String? {
        switch self {
        case .unavailable(let reason): return "The VM has no job channel: \(reason)"
        case .closed: return "The VM closed the job channel"
        case .timedOut: return "The VM did not answer in time"
        case .frameTooLarge(let bytes): return "The VM job message is too large (\(bytes) bytes)"
        case .malformed(let reason): return "The VM sent a malformed answer: \(reason)"
        case .notInVirtualMachine: return "guest-agent runs only inside a virtual machine"
        }
    }
}

enum GuestProtocol {
    static let version = 1
    /// Port the guest helper listens on.
    static let port: UInt32 = 5118
    /// Room for two full 2 MiB outputs whose every byte needs JSON escaping.
    static let maxFrameBytes = 32 * 1024 * 1024
    /// Job kinds the guest runs. Starting and stopping the VM is the host's work.
    static let jobKinds: Set<String> = ["exec", "write_file", "read_file"]
}

struct GuestRequest: Codable, Sendable, Equatable {
    var version = GuestProtocol.version
    var id: String
    /// Absent for a readiness check.
    var job: MacComputeJobView?
}

struct GuestReply: Codable, Sendable, Equatable {
    var version = GuestProtocol.version
    var id: String
    var status: String
    var result: WorkerJSONValue?
    var error: String?
}

/// One connected stream. Closes its descriptor when released.
final class GuestStream: @unchecked Sendable {
    private let descriptor: Int32
    /// Keeps the owner of the descriptor alive, such as a `VZVirtioSocketConnection`.
    private let owner: AnyObject?

    /// Takes over `descriptor`, which must be a connected stream socket.
    init(descriptor: Int32, owner: AnyObject? = nil) {
        self.descriptor = descriptor
        self.owner = owner
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        var on: Int32 = 1
        _ = setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { Darwin.close(descriptor) }

    func send(_ message: some Encodable, deadline: ContinuousClock.Instant) throws {
        let body = try JSONEncoder().encode(message)
        guard body.count <= GuestProtocol.maxFrameBytes else { throw GuestChannelError.frameTooLarge(body.count) }
        var frame = withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0) }
        frame.append(body)
        var sent = 0
        while sent < frame.count {
            try wait(for: Int16(POLLOUT), until: deadline)
            let n = frame.withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress! + sent, frame.count - sent) }
            if n > 0 {
                sent += n
            } else if n == 0 || ![EINTR, EAGAIN, EWOULDBLOCK].contains(errno) {
                throw GuestChannelError.closed
            }
        }
    }

    func receive<Message: Decodable>(_ type: Message.Type, deadline: ContinuousClock.Instant) throws -> Message {
        let header = try read(4, deadline: deadline)
        let length = header.reduce(0) { $0 << 8 | Int($1) }
        guard length <= GuestProtocol.maxFrameBytes else { throw GuestChannelError.frameTooLarge(length) }
        let body = try read(length, deadline: deadline)
        do {
            return try JSONDecoder().decode(type, from: body)
        } catch {
            throw GuestChannelError.malformed("not a valid message")
        }
    }

    /// Grows only as bytes arrive, so a large announced length costs nothing by itself.
    private func read(_ count: Int, deadline: ContinuousClock.Instant) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: min(count, 65536))
        while data.count < count {
            try wait(for: Int16(POLLIN), until: deadline)
            let n = Darwin.read(descriptor, &buffer, min(buffer.count, count - data.count))
            if n > 0 {
                data.append(buffer, count: n)
            } else if n == 0 || ![EINTR, EAGAIN, EWOULDBLOCK].contains(errno) {
                throw GuestChannelError.closed
            }
        }
        return data
    }

    private func wait(for events: Int16, until deadline: ContinuousClock.Instant) throws {
        while true {
            let left = ContinuousClock.now.duration(to: deadline)
            guard left > .zero else { throw GuestChannelError.timedOut }
            var item = pollfd(fd: descriptor, events: events, revents: 0)
            let ready = poll(&item, 1, Int32(min(left / .milliseconds(1), 1000)) + 1)
            if ready > 0 { return }
            if ready < 0, errno != EINTR { throw GuestChannelError.closed }
        }
    }
}

/// Host side: runs one job in the guest and returns its outcome.
enum GuestClient {
    /// Added to a command's own time limit for starting it and sending its output.
    static let graceSeconds = 30

    static func run(_ job: MacComputeJobView, over stream: GuestStream) async -> WorkerJobOutcome {
        guard GuestProtocol.jobKinds.contains(job.kind) else {
            return .failed("'\(job.kind)' does not run inside the VM")
        }
        do {
            let reply = try await exchange(
                GuestRequest(id: job.id, job: job),
                over: stream,
                timeout: .seconds(timeoutSeconds(for: job) + graceSeconds)
            )
            switch reply.status {
            case "completed": return WorkerJobOutcome(status: "completed", result: reply.result, error: nil)
            case "failed": return .failed(reply.error ?? "The job failed inside the VM")
            default: throw GuestChannelError.malformed("unknown status")
            }
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    /// Succeeds once the guest helper answers.
    static func ping(over stream: GuestStream, timeout: Duration) async throws {
        let reply = try await exchange(GuestRequest(id: UUID().uuidString), over: stream, timeout: timeout)
        guard reply.status == "ready" else { throw GuestChannelError.malformed("not ready") }
    }

    /// The limit the guest applies to the same job, so the host never gives up first.
    static func timeoutSeconds(for job: MacComputeJobView) -> Int {
        var requested = SandboxedWorkspaceExecutor.defaultExecTimeoutSeconds
        if case .object(let fields)? = job.payload, case .int(let seconds)? = fields["timeoutSeconds"] {
            requested = Int(clamping: seconds)
        }
        return max(1, min(requested, SandboxedWorkspaceExecutor.maxExecTimeoutSeconds))
    }

    private static func exchange(_ request: GuestRequest, over stream: GuestStream, timeout: Duration) async throws -> GuestReply {
        let deadline = ContinuousClock.now + timeout
        let reply = try await onBlockingQueue {
            try stream.send(request, deadline: deadline)
            return try stream.receive(GuestReply.self, deadline: deadline)
        }
        guard reply.version == GuestProtocol.version, reply.id == request.id else {
            throw GuestChannelError.malformed("it answers a different request")
        }
        return reply
    }
}

/// Blocking socket work must not occupy a thread of the Swift concurrency pool.
private func onBlockingQueue<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(with: Result { try work() })
        }
    }
}

/// Guest side: answers the host's requests inside the VM.
///
/// It uses the same executor as the sandbox worker, so paths, output and time limits behave the
/// same. It adds no sandbox: the VM is the boundary.
struct GuestAgent: Sendable {
    static let maxConnections = 4
    static let requestTimeout: Duration = .seconds(60)

    let executor: any WorkerJobExecuting

    init(executor: any WorkerJobExecuting) {
        self.executor = executor
    }

    init(workRoot: String) throws {
        executor = try SandboxedWorkspaceExecutor(leaseRoot: workRoot, maxSlots: 1, enforceSeatbeltOnExec: false)
    }

    func answer(_ stream: GuestStream) async {
        do {
            let deadline = ContinuousClock.now + Self.requestTimeout
            let request = try await onBlockingQueue { try stream.receive(GuestRequest.self, deadline: deadline) }
            let reply = await reply(to: request)
            let replyDeadline = ContinuousClock.now + Self.requestTimeout
            try await onBlockingQueue { try stream.send(reply, deadline: replyDeadline) }
        } catch {
            // The host sees a closed connection and reports the job as failed.
        }
    }

    private func reply(to request: GuestRequest) async -> GuestReply {
        guard request.version == GuestProtocol.version else {
            return GuestReply(id: request.id, status: "failed", error: "The VM image and mac-runner versions do not match")
        }
        guard let job = request.job else { return GuestReply(id: request.id, status: "ready") }
        guard GuestProtocol.jobKinds.contains(job.kind) else {
            return GuestReply(id: request.id, status: "failed", error: "'\(job.kind)' does not run inside the VM")
        }
        let outcome = await executor.execute(job: job)
        return GuestReply(id: request.id, status: outcome.status, result: outcome.result, error: outcome.error)
    }

    static var isInsideVirtualMachine: Bool {
        var present: Int32 = 0
        var size = MemoryLayout<Int32>.size
        return sysctlbyname("kern.hv_vmm_present", &present, &size, nil, 0) == 0 && present == 1
    }

    /// Listens for the host until the VM stops.
    func serve(port: UInt32 = GuestProtocol.port) async throws {
        guard Self.isInsideVirtualMachine else { throw GuestChannelError.notInVirtualMachine }
        let listener = socket(AF_VSOCK, SOCK_STREAM, 0)
        guard listener >= 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
        defer { Darwin.close(listener) }
        var address = sockaddr_vm()
        address.svm_len = UInt8(MemoryLayout<sockaddr_vm>.size)
        address.svm_family = sa_family_t(AF_VSOCK)
        address.svm_port = port
        address.svm_cid = VMADDR_CID_ANY
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, socklen_t(MemoryLayout<sockaddr_vm>.size))
            }
        }
        guard bound == 0, listen(listener, Int32(Self.maxConnections)) == 0 else {
            throw POSIXError(.init(rawValue: errno) ?? .EIO)
        }

        try await withThrowingTaskGroup(of: Void.self) { group in
            var open = 0
            while true {
                if open >= Self.maxConnections {
                    try await group.next()
                    open -= 1
                }
                guard let stream = try await onBlockingQueue({ try Self.acceptHost(on: listener) }) else { continue }
                open += 1
                group.addTask { await answer(stream) }
            }
        }
    }

    /// Returns `nil` for a peer that is not the host, such as another process in the guest.
    private static func acceptHost(on listener: Int32) throws -> GuestStream? {
        var peer = sockaddr_vm()
        var length = socklen_t(MemoryLayout<sockaddr_vm>.size)
        let connection = withUnsafeMutablePointer(to: &peer) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(listener, $0, &length) }
        }
        guard connection >= 0 else {
            if errno == EINTR || errno == ECONNABORTED { return nil }
            throw POSIXError(.init(rawValue: errno) ?? .EIO)
        }
        guard isHost(peer) else {
            Darwin.close(connection)
            return nil
        }
        return GuestStream(descriptor: connection)
    }

    static func isHost(_ peer: sockaddr_vm) -> Bool {
        peer.svm_family == sa_family_t(AF_VSOCK) && peer.svm_cid == UInt32(VMADDR_CID_HOST)
    }
}
