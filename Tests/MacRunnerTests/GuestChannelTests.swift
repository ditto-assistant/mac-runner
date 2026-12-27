import Darwin
import Foundation
import XCTest
@testable import MacRunner

final class GuestChannelTests: XCTestCase {
    /// Answers every job with a fixed outcome and remembers what it was asked.
    private actor FakeExecutor: WorkerJobExecuting {
        private(set) var jobs: [MacComputeJobView] = []
        private let outcome: WorkerJobOutcome
        init(_ outcome: WorkerJobOutcome) { self.outcome = outcome }
        var activeLeaseCount: Int { 0 }
        func execute(job: MacComputeJobView) async -> WorkerJobOutcome {
            jobs.append(job)
            return outcome
        }
        func cleanupAllLeases() async {}
    }

    private static func socketPair() throws -> (host: GuestStream, guest: Int32) {
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw POSIXError(.EIO) }
        return (GuestStream(descriptor: fds[0]), fds[1])
    }

    private func job(_ kind: String = "exec", lease: String = "lease-1", payload: [String: WorkerJSONValue] = [:]) -> MacComputeJobView {
        MacComputeJobView(id: "job-1", leaseId: lease, nodeId: "node-1", kind: kind, payload: .object(payload))
    }

    /// Runs `job` against a guest that writes `raw` and hangs up.
    private func outcome(whenGuestSends raw: Data) async throws -> WorkerJobOutcome {
        let pair = try Self.socketPair()
        let guest = pair.guest
        Thread.detachNewThread {
            raw.withUnsafeBytes { _ = Darwin.write(guest, $0.baseAddress, $0.count) }
            // Wait for the request, so the host never fails on sending.
            var byte: UInt8 = 0
            _ = Darwin.read(guest, &byte, 1)
            Darwin.close(guest)
        }
        return await GuestClient.run(job(), over: pair.host)
    }

    private func frame(_ json: String, length: Int? = nil) -> Data {
        let count = UInt32(length ?? json.utf8.count).bigEndian
        return withUnsafeBytes(of: count) { Data($0) } + Data(json.utf8)
    }

    func testJobAndOutcomeCrossTheChannelUnchanged() async throws {
        let big = String(repeating: "\u{0}\"é", count: 300_000)
        let expected = WorkerJobOutcome.completed(.object(["exitCode": .int(3), "stdout": .string(big)]))
        let executor = FakeExecutor(expected)
        let pair = try Self.socketPair()
        let agent = Task { await GuestAgent(executor: executor).answer(GuestStream(descriptor: pair.guest)) }
        let sent = job("exec", payload: ["argv": .array([.string("/bin/echo"), .string("hi")]), "timeoutSeconds": .int(5)])
        let got = await GuestClient.run(sent, over: pair.host)
        await agent.value
        XCTAssertEqual(got, expected)
        let received = await executor.jobs
        XCTAssertEqual(received, [sent])
    }

    func testReadinessCheckRunsNothing() async throws {
        let executor = FakeExecutor(.failed("must not run"))
        let pair = try Self.socketPair()
        let agent = Task { await GuestAgent(executor: executor).answer(GuestStream(descriptor: pair.guest)) }
        try await GuestClient.ping(over: pair.host, timeout: .seconds(5))
        await agent.value
        let received = await executor.jobs
        XCTAssertTrue(received.isEmpty)
    }

    func testBothSidesRefuseOtherJobKinds() async throws {
        for kind in ["start_vm", "delete_vm", "desktop_input", "open_app", "EXEC", ""] {
            let executor = FakeExecutor(.completed(.null))
            let host = await GuestClient.run(job(kind), over: try Self.socketPair().host)
            XCTAssertEqual(host.status, "failed", kind)

            // A host that asks anyway is refused by the guest.
            let pair = try Self.socketPair()
            let agent = Task { await GuestAgent(executor: executor).answer(GuestStream(descriptor: pair.guest)) }
            let deadline = ContinuousClock.now + .seconds(5)
            try pair.host.send(GuestRequest(id: "x", job: job(kind)), deadline: deadline)
            XCTAssertEqual(try pair.host.receive(GuestReply.self, deadline: deadline).status, "failed", kind)
            await agent.value
            let received = await executor.jobs
            XCTAssertTrue(received.isEmpty, kind)
        }
    }

    func testHostileGuestAnswersOnlyFailTheJob() async throws {
        for (name, raw) in [
            ("hangs up", Data()),
            ("half a header", Data([0, 0])),
            ("huge length", frame("{}", length: Int(UInt32.max))),
            ("just over the limit", frame("{}", length: GuestProtocol.maxFrameBytes + 1)),
            ("short body", frame("{}", length: 100)),
            ("not JSON", frame("<html>")),
            ("another job's answer", frame(#"{"version":1,"id":"job-2","status":"completed"}"#)),
            ("another version", frame(#"{"version":2,"id":"job-1","status":"completed"}"#)),
            ("unknown status", frame(#"{"version":1,"id":"job-1","status":"ready"}"#))
        ] {
            let got = try await outcome(whenGuestSends: raw)
            XCTAssertEqual(got.status, "failed", name)
            XCTAssertNil(got.result, name)
        }
        let good = try await outcome(whenGuestSends: frame(#"{"version":1,"id":"job-1","status":"completed"}"#))
        XCTAssertEqual(good.status, "completed")
    }

    func testSilentPeerTimesOut() async throws {
        let pair = try Self.socketPair()
        defer { Darwin.close(pair.guest) }
        let started = Date()
        do {
            try await GuestClient.ping(over: pair.host, timeout: .milliseconds(200))
            XCTFail("a silent guest is not ready")
        } catch {
            XCTAssertEqual(error as? GuestChannelError, .timedOut)
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 3)
    }

    func testHostWaitsLongerThanTheGuestLimit() {
        func limit(_ value: WorkerJSONValue?) -> Int {
            GuestClient.timeoutSeconds(for: job("exec", payload: value.map { ["timeoutSeconds": $0] } ?? [:]))
        }
        XCTAssertEqual(limit(nil), SandboxedWorkspaceExecutor.defaultExecTimeoutSeconds)
        XCTAssertEqual(limit(.int(5)), 5)
        XCTAssertEqual(limit(.int(-1)), 1)
        XCTAssertEqual(limit(.int(.max)), SandboxedWorkspaceExecutor.maxExecTimeoutSeconds)
    }

    func testOnlyTheHostMayConnect() {
        var peer = sockaddr_vm()
        peer.svm_family = sa_family_t(AF_VSOCK)
        peer.svm_cid = UInt32(VMADDR_CID_HOST)
        XCTAssertTrue(GuestAgent.isHost(peer))
        for cid: UInt32 in [0, 1, 3, .max] {
            peer.svm_cid = cid
            XCTAssertFalse(GuestAgent.isHost(peer), "\(cid)")
        }
    }

    // MARK: - VM executor

    private func makeExecutor(guestJobs: Bool, agent: GuestAgent?, startTimeout: Duration = .seconds(5)) throws -> (VirtualizationWorkerExecutor, URL) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("guest-channel-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let image = root.appendingPathComponent("base.img")
        try Data(repeating: 7, count: 4096).write(to: image)
        let driver = InMemoryVMDriver(guestStream: { _ in
            guard let agent else { throw GuestChannelError.unavailable("no helper") }
            let pair = try Self.socketPair()
            Task { await agent.answer(GuestStream(descriptor: pair.guest)) }
            return pair.host
        })
        let manager = MacOSVMManager(
            driver: driver,
            cloneManager: APFSCloneManager(rootDirectory: root.appendingPathComponent("vms")),
            registryURL: root.appendingPathComponent("registry.json"),
            applyNetworkRulesDryRun: true
        )
        return (
            try VirtualizationWorkerExecutor(
                baseImagePath: image.path,
                vmManager: manager,
                guestJobsEnabled: guestJobs,
                guestStartTimeout: startTimeout
            ),
            root
        )
    }

    func testVMExecutorRunsJobsOnlyWhenSwitchedOnAndOnlyForItsLease() async throws {
        let fake = FakeExecutor(.completed(.object(["exitCode": .int(0)])))
        let (off, offRoot) = try makeExecutor(guestJobs: false, agent: GuestAgent(executor: fake))
        defer { try? FileManager.default.removeItem(at: offRoot) }
        let offStart = await off.execute(job: job("start_vm"))
        XCTAssertEqual(offStart.status, "completed", offStart.error ?? "")
        let offExec = await off.execute(job: job())
        XCTAssertEqual(offExec.status, "failed")
        let offJobs = await fake.jobs
        XCTAssertTrue(offJobs.isEmpty)
        await off.cleanupAllLeases()

        let (on, onRoot) = try makeExecutor(guestJobs: true, agent: GuestAgent(executor: fake))
        defer { try? FileManager.default.removeItem(at: onRoot) }
        let early = await on.execute(job: job())
        XCTAssertEqual(early.status, "failed", "no VM yet")
        let start = await on.execute(job: job("start_vm"))
        XCTAssertEqual(start.status, "completed", start.error ?? "")
        let exec = await on.execute(job: job())
        XCTAssertEqual(exec.status, "completed", exec.error ?? "")
        let other = await on.execute(job: job(lease: "lease-2"))
        XCTAssertEqual(other.status, "failed", "another lease")
        let deleted = await on.execute(job: job("delete_vm"))
        XCTAssertEqual(deleted.status, "completed", deleted.error ?? "")
        let late = await on.execute(job: job())
        XCTAssertEqual(late.status, "failed", "after deletion")
        let count = await fake.jobs.count
        XCTAssertEqual(count, 1)
    }

    func testVMWhoseHelperNeverAnswersIsRemoved() async throws {
        let (executor, root) = try makeExecutor(guestJobs: true, agent: nil, startTimeout: .milliseconds(600))
        defer { try? FileManager.default.removeItem(at: root) }
        let start = await executor.execute(job: job("start_vm"))
        XCTAssertEqual(start.status, "failed")
        let count = await executor.activeLeaseCount
        XCTAssertEqual(count, 0)
        let left = (try? FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("vms").path)) ?? []
        XCTAssertEqual(left, [], "the VM's disk must be gone")
    }

    func testChannelIsOwnerOnlyAndOffByDefault() throws {
        for policy in [VMSecurityPolicy.strictMultiTenant, .tier2Confidential, .ownerInteractiveDesktop, VMSecurityPolicy()] {
            XCTAssertFalse(policy.allowGuestJobs)
        }
        var policy = VMSecurityPolicy.tier2Confidential
        XCTAssertTrue(policy.isTier2LockdownCompliant)
        policy.allowGuestJobs = true
        XCTAssertFalse(policy.isTier2LockdownCompliant)
        XCTAssertNoThrow(try policy.validate(forAccessPolicy: .ownerOnly))
        XCTAssertThrowsError(try policy.validate(forAccessPolicy: .publicPool))

        let pool = try VirtualizationWorkerExecutor(accessPolicy: .publicPool, guestJobsEnabled: true)
        XCTAssertThrowsError(try pool.resolvedVMSecurityPolicy())
        XCTAssertFalse(try VirtualizationWorkerExecutor().guestJobsEnabled)
    }

    func testAgentRefusesToRunOutsideAVM() async throws {
        try XCTSkipIf(GuestAgent.isInsideVirtualMachine, "this machine is a VM")
        do {
            try await GuestAgent(executor: FakeExecutor(.completed(.null))).serve()
            XCTFail("must refuse")
        } catch {
            XCTAssertEqual(error as? GuestChannelError, .notInVirtualMachine)
        }
    }

    /// The guest uses the worker's own executor, so files and commands behave as in the sandbox.
    func testRealCommandsAndFilesThroughTheChannel() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["CI"] != nil, "runs real commands; hosted machines only")
        let work = FileManager.default.temporaryDirectory.appendingPathComponent("guest-work-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: work) }
        let (executor, root) = try makeExecutor(guestJobs: true, agent: GuestAgent(workRoot: work.path))
        defer { try? FileManager.default.removeItem(at: root) }
        let start = await executor.execute(job: job("start_vm"))
        XCTAssertEqual(start.status, "completed", start.error ?? "")

        let text = Data("hello from the host".utf8).base64EncodedString()
        let write = await executor.execute(job: job("write_file", payload: ["path": .string("/work/a.txt"), "dataBase64": .string(text)]))
        XCTAssertEqual(write.status, "completed", write.error ?? "")
        let exec = await executor.execute(job: job("exec", payload: ["argv": .array([.string("/bin/cat"), .string("a.txt")])]))
        guard case .object(let result)? = exec.result else { return XCTFail(exec.error ?? "no result") }
        XCTAssertEqual(result["stdout"], .string("hello from the host"))
        XCTAssertEqual(result["exitCode"], .int(0))
        let read = await executor.execute(job: job("read_file", payload: ["path": .string("/work/a.txt")]))
        guard case .object(let file)? = read.result else { return XCTFail(read.error ?? "no result") }
        XCTAssertEqual(file["dataBase64"], .string(text))

        let slow = await executor.execute(job: job("exec", payload: ["argv": .array([.string("/bin/sleep"), .string("30")]), "timeoutSeconds": .int(1)]))
        guard case .object(let stopped)? = slow.result else { return XCTFail(slow.error ?? "no result") }
        XCTAssertEqual(stopped["timedOut"], .bool(true))
        let escape = await executor.execute(job: job("read_file", payload: ["path": .string("../../etc/passwd")]))
        XCTAssertEqual(escape.status, "failed")
        await executor.cleanupAllLeases()
    }
}
