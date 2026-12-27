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
        return (try GuestStream(descriptor: fds[0]), fds[1])
    }

    private func job(_ kind: String = "exec", lease: String = "lease-1", payload: [String: WorkerJSONValue] = [:]) -> MacComputeJobView {
        MacComputeJobView(id: "job-1", leaseId: lease, nodeId: "node-1", kind: kind, payload: .object(payload))
    }

    /// Small enough for a hosted runner, which has 3 processors.
    private func startJob() -> MacComputeJobView {
        job("start_vm", payload: ["vcpu": .int(2), "memoryGib": .int(2)])
    }

    /// Runs `job` against a guest that writes `raw` and hangs up.
    private func outcome(whenGuestSends raw: Data, to kind: String = "exec") async throws -> WorkerJobOutcome {
        let pair = try Self.socketPair()
        let guest = pair.guest
        Thread.detachNewThread {
            var on: Int32 = 1
            _ = setsockopt(guest, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            raw.withUnsafeBytes { _ = Darwin.write(guest, $0.baseAddress, $0.count) }
            // Wait for the request, so the host never fails on sending.
            var byte: UInt8 = 0
            _ = Darwin.read(guest, &byte, 1)
            Darwin.close(guest)
        }
        return await GuestClient.run(job(kind), over: pair.host)
    }

    private func frame(_ json: String, length: Int? = nil) -> Data {
        let count = UInt32(length ?? json.utf8.count).bigEndian
        return withUnsafeBytes(of: count) { Data($0) } + Data(json.utf8)
    }

    func testJobAndOutcomeCrossTheChannelUnchanged() async throws {
        let big = String(repeating: "\u{0}\"é", count: 300_000)
        let expected = WorkerJobOutcome.completed(.object([
            "exitCode": .int(3), "stdout": .string(big), "stderr": .string(""), "durationMs": .int(7),
            "timedOut": .bool(false), "stdoutTruncated": .bool(true), "stderrTruncated": .bool(false)
        ]))
        let executor = FakeExecutor(expected)
        let pair = try Self.socketPair()
        let guest = try GuestStream(descriptor: pair.guest)
        let agent = Task { await GuestAgent(executor: executor).answer(guest) }
        var sent = job("exec", payload: ["argv": .array([.string("/bin/echo"), .string("hi")]), "timeoutSeconds": .int(5)])
        sent.requester = MacComputeJobRequester(userId: "42", scope: "personal")
        let got = await GuestClient.run(sent, over: pair.host)
        await agent.value
        XCTAssertEqual(got, expected)
        let received = await executor.jobs
        XCTAssertEqual(received.map(\.payload), [sent.payload])
        XCTAssertEqual(received.map(\.leaseId), [sent.leaseId])
        XCTAssertEqual(received.map(\.nodeId), [""], "the guest never learns the node")
        XCTAssertNil(received.first?.requester, "or who asked")
    }

    /// Base64 of 0xFF bytes is all slashes, the worst case for JSON.
    func testTheLargestFileFits() async throws {
        let content = Data(repeating: 0xFF, count: SandboxedWorkspaceExecutor.hardMaxReadBytes).base64EncodedString()
        let expected = WorkerJobOutcome.completed(.object(["dataBase64": .string(content), "truncated": .bool(true)]))
        let pair = try Self.socketPair()
        let guest = try GuestStream(descriptor: pair.guest)
        let agent = Task { await GuestAgent(executor: FakeExecutor(expected)).answer(guest) }
        let got = await GuestClient.run(job("read_file"), over: pair.host)
        await agent.value
        XCTAssertEqual(got, expected, got.error ?? "")
    }

    func testReadinessCheckRunsNothing() async throws {
        let executor = FakeExecutor(.failed("must not run"))
        let pair = try Self.socketPair()
        let guest = try GuestStream(descriptor: pair.guest)
        let agent = Task { await GuestAgent(executor: executor).answer(guest) }
        try await GuestClient.ping(over: pair.host, timeout: .seconds(5))
        await agent.value
        let received = await executor.jobs
        XCTAssertTrue(received.isEmpty)
    }

    func testBothSidesRefuseOtherJobKinds() async throws {
        for kind in ["start_vm", "delete_vm", "desktop_input", "open_app", "EXEC", ""] {
            let executor = FakeExecutor(.completed(.null))
            let unused = try Self.socketPair()
            defer { Darwin.close(unused.guest) }
            let host = await GuestClient.run(job(kind), over: unused.host)
            XCTAssertEqual(host.status, "failed", kind)

            // A host that asks anyway is refused by the guest.
            let pair = try Self.socketPair()
            let guest = try GuestStream(descriptor: pair.guest)
        let agent = Task { await GuestAgent(executor: executor).answer(guest) }
            let deadline = ContinuousClock.now + .seconds(5)
            try pair.host.send(GuestRequest(id: "x", job: GuestJob(leaseId: "l", kind: kind)), limit: 4096, deadline: deadline)
            XCTAssertEqual(try pair.host.receive(GuestReply.self, limit: 65536, deadline: deadline).status, "failed", kind)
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
            ("just over the limit", frame("{}", length: GuestProtocol.maxReplyBytes(for: "exec") + 1)),
            ("short body", frame("{}", length: 100)),
            ("not JSON", frame("<html>")),
            ("another job's answer", frame(#"{"version":1,"id":"job-2","status":"completed"}"#)),
            ("another version", frame(#"{"version":2,"id":"job-1","status":"completed"}"#)),
            ("unknown status", frame(#"{"version":1,"id":"job-1","status":"ready"}"#)),
            ("empty message", frame("")),
            ("no result", frame(#"{"version":1,"id":"job-1","status":"completed"}"#)),
            ("another kind's result", frame(#"{"version":1,"id":"job-1","status":"completed","result":{"ok":true,"bytesWritten":1}}"#)),
            ("wrong types", frame(#"{"version":1,"id":"job-1","status":"completed","result":{"exitCode":"0","stdout":[],"stderr":{}}}"#)),
            ("deep nesting", frame(#"{"version":1,"id":"job-1","status":"completed","result":"# + String(repeating: "[", count: 200_000)))
        ] {
            let got = try await outcome(whenGuestSends: raw)
            XCTAssertEqual(got.status, "failed", name)
            XCTAssertNil(got.result, name)
        }
        // Fields the host does not know never go further.
        let extra = #"{"version":1,"id":"job-1","status":"completed","result":{"exitCode":0,"stdout":"","stderr":"","userId":"1","x":{"y":[1]}}}"#
        let good = try await outcome(whenGuestSends: frame(extra))
        guard case .object(let fields)? = good.result else { return XCTFail(good.error ?? "no result") }
        XCTAssertEqual(Set(fields.keys), ["exitCode", "stdout", "stderr", "durationMs", "timedOut", "stdoutTruncated", "stderrTruncated"])

        let long = #"{"version":1,"id":"job-1","status":"failed","error":""# + String(repeating: "x", count: 100_000) + #""}"#
        let failed = try await outcome(whenGuestSends: frame(long))
        XCTAssertEqual(failed.error?.utf8.count, GuestProtocol.maxErrorBytes)
        let marks = #"{"version":1,"id":"job-1","status":"failed","error":"a"# + String(repeating: "\u{301}", count: 100_000) + #""}"#
        let oneCharacter = try await outcome(whenGuestSends: frame(marks))
        XCTAssertLessThan(oneCharacter.error?.utf8.count ?? .max, GuestProtocol.maxErrorBytes + 8)
        for file in [#"{"dataBase64":"***"}"#, #"{}"#] {
            let read = try await outcome(
                whenGuestSends: frame(#"{"version":1,"id":"job-1","status":"completed","result":"# + file + "}"),
                to: "read_file"
            )
            XCTAssertEqual(read.status, "failed", file)
        }
    }

    func testCancellingEndsAWaitAtOnce() async throws {
        let pair = try Self.socketPair()
        defer { Darwin.close(pair.guest) }
        let (host, waiting) = (pair.host, job())
        let work = Task { await GuestClient.run(waiting, over: host) }
        try await Task.sleep(for: .milliseconds(200))
        let started = Date()
        work.cancel()
        let got = await work.value
        XCTAssertEqual(got.status, "failed")
        XCTAssertLessThan(Date().timeIntervalSince(started), 3)
    }

    /// A guest that stops reading must not hold a large send for the command's whole time limit.
    func testSendHasItsOwnLimit() async throws {
        let pair = try Self.socketPair()
        defer { Darwin.close(pair.guest) }
        let big = GuestRequest(id: "x", job: GuestJob(leaseId: "l", kind: "write_file", payload: .string(String(repeating: "x", count: 4_000_000))))
        XCTAssertThrowsError(try pair.host.send(big, limit: 8_000_000, deadline: .now + .milliseconds(200))) {
            XCTAssertEqual($0 as? GuestChannelError, .timedOut)
        }
        XCTAssertThrowsError(try pair.host.send(big, limit: 1000, deadline: .now + .seconds(1)))
        XCTAssertLessThan(GuestClient.sendTimeout, .seconds(60))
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

    private func makeExecutor(
        guestJobs: Bool,
        agent: GuestAgent?,
        startTimeout: Duration = .seconds(5)
    ) throws -> (VirtualizationWorkerExecutor, URL) {
        let (executor, _, root) = try makeExecutorAndManager(guestJobs: guestJobs, agent: agent, startTimeout: startTimeout)
        return (executor, root)
    }

    private func makeExecutorAndManager(
        guestJobs: Bool,
        agent: GuestAgent?,
        startTimeout: Duration = .seconds(5)
    ) throws -> (VirtualizationWorkerExecutor, MacOSVMManager, URL) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("guest-channel-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let image = root.appendingPathComponent("base.img")
        try Data(repeating: 7, count: 4096).write(to: image)
        let driver = InMemoryVMDriver(guestStream: { _ in
            guard let agent else { throw GuestChannelError.unavailable("no helper") }
            let pair = try Self.socketPair()
            let guest = try GuestStream(descriptor: pair.guest)
            Task { await agent.answer(guest) }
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
            manager,
            root
        )
    }

    func testVMExecutorRunsJobsOnlyWhenSwitchedOnAndOnlyForItsLease() async throws {
        let fake = FakeExecutor(.completed(.object(["exitCode": .int(0), "stdout": .string(""), "stderr": .string("")])))
        let (off, offRoot) = try makeExecutor(guestJobs: false, agent: GuestAgent(executor: fake))
        defer { try? FileManager.default.removeItem(at: offRoot) }
        let offStart = await off.execute(job: startJob())
        XCTAssertEqual(offStart.status, "completed", offStart.error ?? "")
        let offExec = await off.execute(job: job())
        XCTAssertEqual(offExec.status, "failed")
        let offJobs = await fake.jobs
        XCTAssertTrue(offJobs.isEmpty)
        await off.cleanupAllLeases()
        let afterStop = await off.execute(job: startJob())
        XCTAssertEqual(afterStop.status, "failed", "a stopped worker starts no VM")

        let (on, onRoot) = try makeExecutor(guestJobs: true, agent: GuestAgent(executor: fake))
        defer { try? FileManager.default.removeItem(at: onRoot) }
        let early = await on.execute(job: job())
        XCTAssertEqual(early.status, "failed", "no VM yet")
        let start = await on.execute(job: startJob())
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
        let start = await executor.execute(job: startJob())
        XCTAssertEqual(start.status, "failed")
        let count = await executor.activeLeaseCount
        XCTAssertEqual(count, 0)
        let left = (try? FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("vms").path)) ?? []
        XCTAssertEqual(left, [], "the VM's disk must be gone")
    }

    func testEndingALeaseStopsAStartInProgress() async throws {
        for viaCleanup in [false, true] {
            let (executor, root) = try makeExecutor(guestJobs: true, agent: nil, startTimeout: .seconds(20))
            defer { try? FileManager.default.removeItem(at: root) }
            let request = startJob()
            let start = Task { await executor.execute(job: request) }
            try await Task.sleep(for: .milliseconds(300))
            let starting = await executor.activeLeaseCount
            XCTAssertEqual(starting, 1, "the VM must still be starting for this test to mean anything")
            let early = await executor.execute(job: job())
            XCTAssertEqual(early.status, "failed", "a starting VM takes no jobs")
            let again = await executor.execute(job: startJob())
            XCTAssertEqual(again.status, "failed", "one VM per lease")

            let began = Date()
            if viaCleanup {
                // Cleanup finishes even when the task that asked for it is cancelled.
                let cleanup = Task { await executor.cleanupAllLeases() }
                cleanup.cancel()
                await cleanup.value
            } else {
                let deleted = await executor.execute(job: job("delete_vm"))
                XCTAssertEqual(deleted.status, "completed", deleted.error ?? "")
            }
            let started = await start.value
            XCTAssertEqual(started.status, "failed", "a removed VM never reports that it started")
            XCTAssertLessThan(Date().timeIntervalSince(began), 5)
            let count = await executor.activeLeaseCount
            XCTAssertEqual(count, 0)
            let left = (try? FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("vms").path)) ?? []
            XCTAssertEqual(left, [], "no VM is left behind")
        }
    }

    func testLeaseEndsWhenItsVMWasRemovedElsewhere() async throws {
        let fake = FakeExecutor(.completed(.null))
        let (executor, manager, root) = try makeExecutorAndManager(guestJobs: true, agent: GuestAgent(executor: fake))
        defer { try? FileManager.default.removeItem(at: root) }
        let start = await executor.execute(job: startJob())
        XCTAssertEqual(start.status, "completed", start.error ?? "")
        for vm in await manager.listVMs() { try await manager.destroyVM(namedOrID: vm.id.uuidString, force: true) }
        let deleted = await executor.execute(job: job("delete_vm"))
        XCTAssertEqual(deleted.status, "completed", deleted.error ?? "")
        let count = await executor.activeLeaseCount
        XCTAssertEqual(count, 0)
    }

    /// Cancelling the task that starts a VM must not leave the VM, or wait for its time limit.
    func testCancellingAStartRemovesItsVM() async throws {
        let (executor, root) = try makeExecutor(guestJobs: true, agent: nil, startTimeout: .seconds(20))
        defer { try? FileManager.default.removeItem(at: root) }
        let request = startJob()
        let start = Task { await executor.execute(job: request) }
        try await Task.sleep(for: .milliseconds(300))
        let starting = await executor.activeLeaseCount
        XCTAssertEqual(starting, 1, "the VM must still be starting for this test to mean anything")
        let began = Date()
        start.cancel()
        let got = await start.value
        XCTAssertEqual(got.status, "failed")
        XCTAssertLessThan(Date().timeIntervalSince(began), 5)
        let count = await executor.activeLeaseCount
        XCTAssertEqual(count, 0)
        let left = (try? FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("vms").path)) ?? []
        XCTAssertEqual(left, [], "no VM is left behind")
    }

    func testSavedPoliciesFromEarlierVersionsKeepTheChannelOff() throws {
        var saved = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(VMSecurityPolicy.tier2Confidential)) as? [String: Any])
        XCTAssertNotNil(saved.removeValue(forKey: "allowGuestJobs"))
        let loaded = try JSONDecoder().decode(VMSecurityPolicy.self, from: JSONSerialization.data(withJSONObject: saved))
        XCTAssertEqual(loaded, .tier2Confidential)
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

        XCTAssertThrowsError(try policy.validateForTier2Confidential())
        XCTAssertNoThrow(try VMSecurityPolicy.tier2Confidential.validateForTier2Confidential())
        var profile = VMProfile(name: "p", baseImagePath: "/x", securityPolicy: policy)
        XCTAssertFalse(VMDeviceLockdownPlan.plan(for: profile).isTier2LockedDown)
        profile.securityPolicy = .tier2Confidential
        XCTAssertTrue(VMDeviceLockdownPlan.plan(for: profile).isTier2LockedDown)
        XCTAssertThrowsError(try VirtualizationWorkerExecutor(accessPolicy: .publicPool, guestJobsEnabled: true))
        XCTAssertFalse(try VirtualizationWorkerExecutor().guestJobsEnabled)
    }

    func testAgentTouchesNothingOutsideAVM() throws {
        let work = FileManager.default.temporaryDirectory.appendingPathComponent("guest-none-\(UUID().uuidString)")
        XCTAssertThrowsError(try GuestAgent(workRoot: work.path, insideVirtualMachine: false))
        XCTAssertFalse(FileManager.default.fileExists(atPath: work.path))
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
        let (executor, root) = try makeExecutor(guestJobs: true, agent: GuestAgent(workRoot: work.path, insideVirtualMachine: true))
        defer { try? FileManager.default.removeItem(at: root) }
        let start = await executor.execute(job: startJob())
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
