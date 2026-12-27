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
    /// Job kinds the guest runs. Starting and stopping the VM is the host's work.
    static let jobKinds: Set<String> = ["exec", "write_file", "read_file"]
    static let maxRequestBytes = 32 * 1024 * 1024
    static let maxErrorBytes = 4096
    /// Each output is at most 2 MiB. A byte that is not UTF-8 becomes three bytes.
    static let maxOutputBytes = 3 * SandboxedWorkspaceExecutor.maxExecOutputBytes

    /// Cuts by bytes: one visible character can be megabytes of combining marks.
    static func shortened(_ error: String) -> String {
        error.utf8.count <= maxErrorBytes ? error : String(decoding: error.utf8.prefix(maxErrorBytes), as: UTF8.self)
    }

    /// The largest honest reply: two outputs whose every byte needs six for JSON, or one encoded file.
    static func maxReplyBytes(for kind: String?) -> Int {
        switch kind {
        case "exec": return 12 * SandboxedWorkspaceExecutor.maxExecOutputBytes + 65536
        case "read_file": return SandboxedWorkspaceExecutor.hardMaxReadBytes / 3 * 4 + 65536
        case .some: return 65536
        case nil: return 1024
        }
    }
}

/// What the guest needs to know about a job. It never learns the node or who asked.
struct GuestJob: Codable, Sendable, Equatable {
    var leaseId: String
    var kind: String
    var payload: WorkerJSONValue?
}

struct GuestRequest: Codable, Sendable, Equatable {
    var version = GuestProtocol.version
    var id: String
    /// Absent for a readiness check.
    var job: GuestJob?
}

struct GuestReply: Codable, Sendable, Equatable {
    var version = GuestProtocol.version
    var id: String
    var status: String
    var result: GuestResult?
    var error: String?
}

/// Every field a guest may return. Fixed fields keep a hostile guest from sending the host, or the
/// backend behind it, anything else.
struct GuestResult: Codable, Sendable, Equatable {
    var exitCode: Int64?
    var stdout: String?
    var stderr: String?
    var durationMs: Int64?
    var timedOut: Bool?
    var stdoutTruncated: Bool?
    var stderrTruncated: Bool?
    var ok: Bool?
    var bytesWritten: Int64?
    var dataBase64: String?
    var truncated: Bool?
    var notFound: Bool?

    /// The fields that belong to `kind`, as the backend expects them.
    func value(for kind: String) throws -> WorkerJSONValue {
        var fields: [String: WorkerJSONValue] = [:]
        switch kind {
        case "exec":
            guard let exitCode, let stdout, let stderr else { throw GuestChannelError.malformed("no command result") }
            guard stdout.utf8.count <= GuestProtocol.maxOutputBytes, stderr.utf8.count <= GuestProtocol.maxOutputBytes else {
                throw GuestChannelError.malformed("too much output")
            }
            fields = ["exitCode": .int(exitCode), "stdout": .string(stdout), "stderr": .string(stderr)]
            fields["durationMs"] = .int(max(0, durationMs ?? 0))
            fields["timedOut"] = .bool(timedOut ?? false)
            fields["stdoutTruncated"] = .bool(stdoutTruncated ?? false)
            fields["stderrTruncated"] = .bool(stderrTruncated ?? false)
        case "write_file":
            guard ok == true, let bytesWritten, bytesWritten >= 0 else { throw GuestChannelError.malformed("no write result") }
            fields = ["ok": .bool(true), "bytesWritten": .int(bytesWritten)]
        case "read_file":
            if notFound == true { return .object(["notFound": .bool(true)]) }
            guard let dataBase64, let data = Data(base64Encoded: dataBase64),
                  data.count <= SandboxedWorkspaceExecutor.hardMaxReadBytes else {
                throw GuestChannelError.malformed("no file content")
            }
            fields = ["dataBase64": .string(dataBase64), "truncated": .bool(truncated ?? false)]
        default:
            throw GuestChannelError.malformed("unexpected result")
        }
        return .object(fields)
    }

    init?(_ value: WorkerJSONValue?) {
        guard let value, let data = try? JSONEncoder().encode(value),
              let decoded = try? JSONDecoder().decode(GuestResult.self, from: data) else { return nil }
        self = decoded
    }
}

/// One connected stream. Closes its descriptor when released.
final class GuestStream: @unchecked Sendable {
    private let descriptor: Int32
    private let onClose: (@Sendable () -> Void)?

    /// Takes over `descriptor`, which must be a connected stream socket, and closes it even on failure.
    init(descriptor: Int32, onClose: (@Sendable () -> Void)? = nil) throws {
        self.descriptor = descriptor
        self.onClose = onClose
        let flags = fcntl(descriptor, F_GETFL)
        var on: Int32 = 1
        // Without these a peer could block the thread for ever, or kill the process by hanging up.
        guard flags >= 0,
              fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0,
              fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
              setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw GuestChannelError.unavailable("its socket could not be prepared")
        }
    }

    deinit {
        Darwin.close(descriptor)
        onClose?()
    }

    /// Wakes any reader or writer, which then fails.
    func cancel() { _ = Darwin.shutdown(descriptor, SHUT_RDWR) }

    private enum Step { case moved(Int), retry, closed }

    private static func step(_ call: () -> Int) -> Step {
        let count = call()
        let error = errno
        if count > 0 { return .moved(count) }
        if count < 0, error == EINTR || error == EAGAIN || error == EWOULDBLOCK { return .retry }
        return .closed
    }

    func send(_ message: some Encodable, limit: Int, deadline: ContinuousClock.Instant) throws {
        let encoder = JSONEncoder()
        // Escaped slashes could double the size of an encoded file.
        encoder.outputFormatting = .withoutEscapingSlashes
        let body = try encoder.encode(message)
        guard body.count <= limit else { throw GuestChannelError.frameTooLarge(body.count) }
        var frame = withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0) }
        frame.append(body)
        var sent = 0
        while sent < frame.count {
            try wait(for: Int16(POLLOUT), until: deadline)
            switch Self.step({ frame.withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress! + sent, frame.count - sent) } }) {
            case .moved(let count): sent += count
            case .retry: continue
            case .closed: throw GuestChannelError.closed
            }
        }
    }

    func receive<Message: Decodable>(_ type: Message.Type, limit: Int, deadline: ContinuousClock.Instant) throws -> Message {
        let header = try read(4, deadline: deadline)
        let length = header.reduce(0) { $0 << 8 | Int($1) }
        guard length <= limit else { throw GuestChannelError.frameTooLarge(length) }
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
            let wanted = min(buffer.count, count - data.count)
            switch Self.step({ Darwin.read(descriptor, &buffer, wanted) }) {
            case .moved(let got): data.append(buffer, count: got)
            case .retry: continue
            case .closed: throw GuestChannelError.closed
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
    static let sendTimeout: Duration = .seconds(30)
    /// Added to a job's own limit. Longer than the guest needs to stop a command and send its output,
    /// so the host never gives up first.
    static let replyGraceSeconds = 45

    static func run(_ job: MacComputeJobView, over stream: GuestStream) async -> WorkerJobOutcome {
        guard GuestProtocol.jobKinds.contains(job.kind) else {
            return .failed("'\(job.kind)' does not run inside the VM")
        }
        do {
            let reply = try await exchange(
                GuestRequest(id: job.id, job: GuestJob(leaseId: job.leaseId, kind: job.kind, payload: job.payload)),
                over: stream,
                replyTimeout: .seconds(timeoutSeconds(for: job) + replyGraceSeconds)
            )
            switch reply.status {
            case "completed":
                guard let result = reply.result else { throw GuestChannelError.malformed("no result") }
                return .completed(try result.value(for: job.kind))
            case "failed":
                return .failed(GuestProtocol.shortened(reply.error ?? "The job failed inside the VM"))
            default:
                throw GuestChannelError.malformed("unknown status")
            }
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    /// Succeeds once the guest helper answers.
    static func ping(over stream: GuestStream, timeout: Duration) async throws {
        let reply = try await exchange(GuestRequest(id: UUID().uuidString), over: stream, replyTimeout: timeout)
        guard reply.status == "ready" else { throw GuestChannelError.malformed("not ready") }
    }

    /// The limit the guest applies to the same job.
    static func timeoutSeconds(for job: MacComputeJobView) -> Int {
        var requested = SandboxedWorkspaceExecutor.defaultExecTimeoutSeconds
        if job.kind == "exec", case .object(let fields)? = job.payload, case .int(let seconds)? = fields["timeoutSeconds"] {
            requested = Int(clamping: seconds)
        }
        return max(1, min(requested, SandboxedWorkspaceExecutor.maxExecTimeoutSeconds))
    }

    private static func exchange(_ request: GuestRequest, over stream: GuestStream, replyTimeout: Duration) async throws -> GuestReply {
        let reply = try await onBlockingQueue(stream) {
            let started = ContinuousClock.now
            try stream.send(request, limit: GuestProtocol.maxRequestBytes, deadline: started + min(sendTimeout, replyTimeout))
            return try stream.receive(
                GuestReply.self,
                limit: GuestProtocol.maxReplyBytes(for: request.job?.kind),
                // A readiness check has one limit for both ways. A job's limit starts once it is sent.
                deadline: (request.job == nil ? started : .now) + replyTimeout
            )
        }
        guard reply.version == GuestProtocol.version, reply.id == request.id else {
            throw GuestChannelError.malformed("it answers a different request")
        }
        return reply
    }
}

/// Blocking socket work must not occupy a thread of the Swift concurrency pool. Cancelling the task
/// ends the work.
private func onBlockingQueue<T: Sendable>(
    _ stream: GuestStream? = nil,
    _ work: @escaping @Sendable () throws -> T
) async throws -> T {
    try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result { try work() })
            }
        }
    } onCancel: {
        stream?.cancel()
    }
}

/// Guest side: answers the host's requests inside the VM.
///
/// It uses the same executor as the sandbox worker, so paths, output and time limits behave the
/// same. It adds no sandbox: the VM is the boundary.
struct GuestAgent: Sendable {
    static let maxConnections = 8
    static let transferTimeout: Duration = .seconds(30)

    let executor: any WorkerJobExecuting

    init(executor: any WorkerJobExecuting) {
        self.executor = executor
    }

    /// Refuses outside a VM before it touches the disk.
    init(workRoot: String, insideVirtualMachine: Bool = GuestAgent.isInsideVirtualMachine) throws {
        guard insideVirtualMachine else { throw GuestChannelError.notInVirtualMachine }
        executor = try SandboxedWorkspaceExecutor(leaseRoot: workRoot, maxSlots: 1, enforceSeatbeltOnExec: false)
    }

    func answer(_ stream: GuestStream) async {
        do {
            let request = try await onBlockingQueue(stream) {
                try stream.receive(
                    GuestRequest.self,
                    limit: GuestProtocol.maxRequestBytes,
                    deadline: ContinuousClock.now + Self.transferTimeout
                )
            }
            let reply = await reply(to: request)
            try await onBlockingQueue(stream) {
                try stream.send(
                    reply,
                    limit: GuestProtocol.maxReplyBytes(for: request.job?.kind),
                    deadline: ContinuousClock.now + Self.transferTimeout
                )
            }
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
        let outcome = await executor.execute(job: MacComputeJobView(
            id: request.id, leaseId: job.leaseId, nodeId: "", kind: job.kind, payload: job.payload
        ))
        return GuestReply(
            id: request.id,
            status: outcome.status,
            result: GuestResult(outcome.result),
            error: outcome.error.map(GuestProtocol.shortened)
        )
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
        _ = fcntl(listener, F_SETFD, FD_CLOEXEC)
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
        guard bound == 0, listen(listener, 64) == 0 else {
            throw POSIXError(.init(rawValue: errno) ?? .EIO)
        }

        try await withThrowingTaskGroup(of: Void.self) { group in
            var open = 0
            while true {
                if open >= Self.maxConnections {
                    try await group.next()
                    open -= 1
                }
                guard let stream = try await onBlockingQueue(nil, { try Self.acceptHost(on: listener) }) else { continue }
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
        let error = errno
        guard connection >= 0 else {
            switch error {
            case EINTR, ECONNABORTED: return nil
            case EMFILE, ENFILE, ENOBUFS, ENOMEM, EAGAIN:
                usleep(100_000)
                return nil
            default: throw POSIXError(.init(rawValue: error) ?? .EIO)
            }
        }
        guard isHost(peer) else {
            Darwin.close(connection)
            return nil
        }
        return try? GuestStream(descriptor: connection)
    }

    static func isHost(_ peer: sockaddr_vm) -> Bool {
        peer.svm_family == sa_family_t(AF_VSOCK) && peer.svm_cid == UInt32(VMADDR_CID_HOST)
    }
}
