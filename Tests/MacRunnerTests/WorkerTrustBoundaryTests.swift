import Darwin
import Foundation
import Security
import XCTest
@testable import MacRunner

/// What a worker may send, accept, start and claim.
final class WorkerTrustBoundaryTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("mac-runner-trust-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: tempDir) }

    // MARK: - Control plane

    func testJobOutputIsNeverRepeatedToARedirectTarget() async throws {
        let sink = try TinyServer { _ in "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}" }
        let redirector = try TinyServer { _ in
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://localhost:\(sink.port)/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        }
        defer { sink.stop(); redirector.stop() }
        let client = MacComputeBackendClient(baseURL: URL(string: "http://127.0.0.1:\(redirector.port)")!, apiToken: "token")
        let output = MacComputeCompleteJobRequest(status: "completed", error: nil, result: .object(["stdout": .string("renter output")]))
        do {
            try await client.completeJob(nodeId: "node-1", jobId: "job-1", request: output)
            XCTFail("A redirect must be an error")
        } catch WorkerDaemonError.httpError(let status, _, _, _) {
            XCTAssertEqual(status, 307)
        }
        XCTAssertEqual(redirector.requests, 1)
        XCTAssertEqual(sink.requests, 0)
    }

    func testBackendAddressAndIdentifiersCannotLeaveTheirPlace() throws {
        for allowed in ["https://api.heyditto.ai", "http://127.0.0.1:8080", "http://[::1]:8080", "http://localhost:1"] {
            XCTAssertTrue(WorkerDaemon.isAllowedBackend(URL(string: allowed)!, accessPolicy: .ownerOnly), allowed)
        }
        for refused in ["http://api.heyditto.ai", "http://127.0.0.1.example.com", "ftp://api.heyditto.ai"] {
            XCTAssertFalse(WorkerDaemon.isAllowedBackend(URL(string: refused)!, accessPolicy: .ownerOnly), refused)
        }
        XCTAssertThrowsError(try makeDaemon(backend: "http://api.heyditto.ai"))
        // A public worker's owner controls what "localhost" means, and could listen there.
        XCTAssertFalse(WorkerDaemon.isAllowedBackend(URL(string: "http://localhost:1")!, accessPolicy: .publicPool))
        XCTAssertFalse(WorkerDaemon.isAllowedBackend(URL(string: "http://127.0.0.1:1")!, accessPolicy: .publicPool))
        XCTAssertTrue(WorkerDaemon.isAllowedBackend(URL(string: "https://api.heyditto.ai")!, accessPolicy: .publicPool))
        for bad in ["", ".", ".."] { XCTAssertThrowsError(try MacComputeBackendClient.escapePathSegment(bad), bad) }
        XCTAssertEqual(try MacComputeBackendClient.escapePathSegment("a/../b"), "a%2F..%2Fb")
    }

    /// A certificate the Mac's owner adds must not be able to stand in for Ditto's servers.
    func testOnlyGivenRootsAreTrusted() throws {
        let roots = try SystemTrust.rootCertificates()
        XCTAssertGreaterThan(roots.count, 20)
        XCTAssertTrue(SystemTrust.permitsEverything([]))
        XCTAssertTrue(SystemTrust.permitsEverything([[kSecTrustSettingsResult: NSNumber(value: SecTrustSettingsResult.trustRoot.rawValue)]]))
        XCTAssertFalse(SystemTrust.permitsEverything([[kSecTrustSettingsResult: NSNumber(value: SecTrustSettingsResult.deny.rawValue)]]))
        XCTAssertFalse(SystemTrust.permitsEverything([[kSecTrustSettingsPolicyString: "example.com"]]), "Limited to one host")
        XCTAssertFalse(SystemTrust.permitsEverything(nil))
        let root = try XCTUnwrap(roots.first { evaluate($0, trusting: roots) })
        XCTAssertFalse(evaluate(root, trusting: roots.filter { SecCertificateCopyData($0) as Data != SecCertificateCopyData(root) as Data }))
    }

    // MARK: - Posture

    func testPublicWorkersRefuseDebuggers() async throws {
        let owner = MockAntiTamperGuard()
        _ = await (try makeDaemon(antiTamper: owner)).collectLivePosture()
        XCTAssertEqual(owner.denyAttachCallCount, 0)
        let shared = MockAntiTamperGuard()
        _ = await (try makeDaemon(access: .publicPool, antiTamper: shared)).collectLivePosture()
        XCTAssertEqual(shared.denyAttachCallCount, 1)
    }

    // MARK: - Virtual machines

    func testFailedStartLeavesNoVMBehindAndSizesAreBounded() async throws {
        let driver = InMemoryVMDriver()
        await driver.setFailStart(.driverError("simulated"))
        let (executor, manager) = try makeExecutor(driver)
        let failed = await executor.execute(job: startJob("lease-1"))
        XCTAssertEqual(failed.status, "failed")
        let leftovers = await manager.listVMs()
        XCTAssertTrue(leftovers.isEmpty)

        await driver.setFailStart(nil)
        for payload: [String: WorkerJSONValue] in [["memoryGib": .int(1 << 34)], ["memoryGib": .int(Int64.max)], ["vcpu": .int(1 << 40)]] {
            let refused = await executor.execute(job: startJob("lease-2", payload))
            XCTAssertEqual(refused.status, "failed", "\(payload)")
        }

        // These share their first 16 characters, which used to be the whole VM name.
        for lease in ["0123456789abcdef-one", "0123456789abcdef-two"] {
            let started = await executor.execute(job: startJob(lease))
            XCTAssertEqual(started.status, "completed", started.error ?? "")
        }
        await executor.cleanupAllLeases()

        let long = String(repeating: "a", count: 127)
        XCTAssertNotEqual(VirtualizationWorkerExecutor.vmName(forLease: long + "1"), VirtualizationWorkerExecutor.vmName(forLease: long + "2"))
        XCTAssertLessThanOrEqual(VirtualizationWorkerExecutor.vmName(forLease: long).count, 64)
    }

    func testGuestDisksMustBePrivateFilesInTheirWorkspace() throws {
        let workspace = tempDir.appendingPathComponent("vm", isDirectory: true)
        let elsewhere = tempDir.appendingPathComponent("host", isDirectory: true)
        for directory in [workspace, elsewhere] { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }
        let disk = workspace.appendingPathComponent("disk.img")
        try Data("disk".utf8).write(to: disk)
        let secret = elsewhere.appendingPathComponent("disk.img")
        try Data("secret".utf8).write(to: secret)
        XCTAssertTrue(VMStorage.isPrivateFile(disk.path, in: workspace.path))
        let realWorkspace = try XCTUnwrap(realpath(workspace.path, nil).map { String(cString: $0) })
        XCTAssertNotEqual(realWorkspace, workspace.path)
        XCTAssertTrue(VMStorage.isPrivateFile(realWorkspace + "/disk.img", in: workspace.path), "Another spelling of the same folder")

        let linkedWorkspace = tempDir.appendingPathComponent("linked-vm")
        try FileManager.default.createSymbolicLink(at: linkedWorkspace, withDestinationURL: elsewhere)
        XCTAssertFalse(VMStorage.isPrivateFile(linkedWorkspace.path + "/disk.img", in: linkedWorkspace.path), "Linked workspace")
        let hardLink = workspace.appendingPathComponent("shared.img")
        try FileManager.default.linkItem(at: secret, to: hardLink)
        XCTAssertFalse(VMStorage.isPrivateFile(hardLink.path, in: workspace.path), "Shared inode")
        let symlink = workspace.appendingPathComponent("symlink.img")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: secret)
        XCTAssertFalse(VMStorage.isPrivateFile(symlink.path, in: workspace.path), "Link")
        XCTAssertFalse(VMStorage.isPrivateFile(workspace.path + "/../host/disk.img", in: workspace.path), "Traversal")
        XCTAssertFalse(VMStorage.isPrivateFile(secret.path, in: workspace.path), "Other folder")
    }

    // MARK: - Guest network

    func testOnlyOrdinaryPublicTrafficReachesTheGuest() throws {
        let bridge = try UserspaceNetworkBridge()
        defer { bridge.stop() }
        try bridge.start()
        XCTAssertTrue(bridge.deliverInboundRelayFrame(ipv4(from: [1, 1, 1, 1], proto: 6)))
        XCTAssertTrue(bridge.deliverInboundRelayFrame(ipv4(from: [8, 8, 8, 8], proto: 1, l4: 0)), "Echo reply")
        XCTAssertTrue(bridge.deliverInboundRelayFrame(ipv6(from: [0x26, 0x06], next: 17)))
        let hostile: [(String, Data)] = [
            ("ARP", ethernet(0x0806, [UInt8](repeating: 0, count: 46))),
            ("VLAN", ethernet(0x8100, [0, 1, 0x08, 0x00] + [UInt8](ipv4(from: [1, 1, 1, 1], proto: 6).dropFirst(14)))),
            ("ICMP redirect", ipv4(from: [8, 8, 8, 8], proto: 1, l4: 5)),
            ("Router advertisement", ipv6(from: [0x26, 0x06], next: 58, l4: 134)),
            ("Neighbor advertisement", ipv6(from: [0x26, 0x06], next: 58, l4: 136)),
            ("Link-local source", ipv6(from: [0xFE, 0x80], next: 17)),
            ("Metadata source", ipv4(from: [169, 254, 169, 254], proto: 6)),
            ("Loopback source", ipv4(from: [127, 0, 0, 1], proto: 6)),
            ("Gateway source", ipv4(from: [198, 18, 0, 1], proto: 6)),
            ("LAN source", ipv4(from: [192, 168, 1, 1], proto: 17)),
            ("IP-in-IP", ipv4(from: [1, 1, 1, 1], proto: 4)),
            ("GRE", ipv4(from: [1, 1, 1, 1], proto: 47)),
            ("IPv6 in IPv4", ipv4(from: [1, 1, 1, 1], proto: 41)),
            ("Source routing", ipv4(from: [1, 1, 1, 1], proto: 6, ihl: 6)),
            ("Truncated IPv4", ipv4(from: [1, 1, 1, 1], proto: 6).prefix(34)),
            ("Truncated IPv6", ipv6(from: [0x26, 0x06], next: 6).prefix(54)),
            ("First fragment", fragment(of: ipv4(from: [1, 1, 1, 1], proto: 17), field: 0x2000)),
            ("Later fragment", fragment(of: ipv4(from: [1, 1, 1, 1], proto: 17), field: 0x00B9)),
        ]
        for (name, frame) in hostile { XCTAssertFalse(bridge.deliverInboundRelayFrame(frame), name) }
        XCTAssertEqual(bridge.stats.inboundFrames, 3)
    }

    private func fragment(of frame: Data, field: UInt16) -> Data {
        var frame = frame
        frame[20] = UInt8(field >> 8)
        frame[21] = UInt8(field & 0xFF)
        return frame
    }

    func testGuestCannotSendTaggedOrSourceRoutedPackets() {
        let filter = UserspacePacketFilter(config: UserspaceNetworkBridgeConfig())
        func forwards(_ frame: Data) -> Bool {
            if case .forwardToRelay = filter.evaluate(frame: frame) { return true }
            return false
        }
        let plain = ipv4(from: [198, 18, 0, 10], to: [1, 1, 1, 1], proto: 6)
        XCTAssertTrue(forwards(plain))
        XCTAssertFalse(forwards(ipv4(from: [198, 18, 0, 10], to: [1, 1, 1, 1], proto: 6, ihl: 6)))
        XCTAssertFalse(forwards(ethernet(0x8100, [0, 1, 0x08, 0x00] + [UInt8](plain.dropFirst(14)))))
    }

    // MARK: - Containers

    func testContainerFoldersAreNeverLinks() throws {
        XCTAssertNoThrow(try RunnerManager.makeDirectory(tempDir.path, "_work"))
        let target = tempDir.appendingPathComponent("documents", isDirectory: true)
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: tempDir.appendingPathComponent("_diag"), withDestinationURL: target)
        XCTAssertThrowsError(try RunnerManager.makeDirectory(tempDir.path, "_diag"))
    }

    // MARK: - Helpers

    private func makeDaemon(
        backend: String = "https://api.heyditto.ai",
        access: WorkerAccessPolicy = .ownerOnly,
        desktop: Bool = false,
        antiTamper: any AntiTamperChecking = MockAntiTamperGuard()
    ) throws -> WorkerDaemon {
        try WorkerDaemon(
            config: WorkerDaemonConfig(
                backendURL: URL(string: backend)!,
                apiToken: "ditto_trust_boundary_token",
                accessPolicy: access,
                driver: .virtualization,
                leaseRoot: tempDir.appendingPathComponent("leases").path,
                allowDevAttestation: true,
                enableDesktop: desktop
            ),
            antiTamper: antiTamper,
            logger: { _ in }
        )
    }

    private func makeExecutor(_ driver: InMemoryVMDriver) throws -> (VirtualizationWorkerExecutor, MacOSVMManager) {
        let image = tempDir.appendingPathComponent("base.img")
        try Data("macos-base".utf8).write(to: image)
        let manager = MacOSVMManager(
            driver: driver,
            cloneManager: APFSCloneManager(rootDirectory: tempDir.appendingPathComponent("vms")),
            applyNetworkRulesDryRun: true,
            hostPhysicalCPUs: 16,
            hostMemoryBytes: 64 * 1_073_741_824
        )
        return (try VirtualizationWorkerExecutor(baseImagePath: image.path, vmManager: manager), manager)
    }

    private func startJob(_ lease: String, _ payload: [String: WorkerJSONValue] = [:]) -> MacComputeJobView {
        MacComputeJobView(id: "job", leaseId: lease, nodeId: "node", kind: "start_vm", payload: .object(payload))
    }

    private func evaluate(_ certificate: SecCertificate, trusting anchors: [SecCertificate]) -> Bool {
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust) == errSecSuccess, let trust else { return false }
        return SystemTrust.evaluate(trust, onlyTrusting: anchors)
    }

    private func ethernet(_ type: UInt16, _ payload: [UInt8]) -> Data {
        Data([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, UInt8(type >> 8), UInt8(type & 0xFF)] + payload)
    }

    private func ipv4(from source: [UInt8], to target: [UInt8] = [198, 18, 0, 10], proto: UInt8, ihl: UInt8 = 5, l4: UInt8 = 0) -> Data {
        let header = Int(ihl) * 4
        var packet = [UInt8](repeating: 0, count: header + 20)
        packet[0] = 0x40 | ihl
        packet[3] = UInt8(packet.count)
        packet[8] = 64
        packet[9] = proto
        packet.replaceSubrange(12..<16, with: source)
        packet.replaceSubrange(16..<20, with: target)
        packet[header] = l4
        packet[header + 2] = 1
        packet[header + 3] = 0xBB
        return ethernet(0x0800, packet)
    }

    private func ipv6(from prefix: [UInt8], next: UInt8, l4: UInt8 = 0) -> Data {
        var packet = [UInt8](repeating: 0, count: 60)
        packet[0] = 0x60
        packet[5] = 20
        packet[6] = next
        packet.replaceSubrange(8..<(8 + prefix.count), with: prefix)
        packet[23] = 1
        // Guest unicast destination 2001:db8::10
        packet[24] = 0x20
        packet[25] = 0x01
        packet[26] = 0x0D
        packet[27] = 0xB8
        packet[39] = 0x10
        packet[40] = l4
        return ethernet(0x86DD, packet)
    }
}

/// Answers every connection with one canned response.
private final class TinyServer: @unchecked Sendable {
    let port: UInt16
    private let lock = NSLock()
    private var count = 0
    private var stopped = false
    var requests: Int { lock.withLock { count } }

    init(_ respond: @escaping @Sendable (String) -> String) throws {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ready = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, length) == 0 && listen(descriptor, 8) == 0 && getsockname(descriptor, $0, &length) == 0
            }
        }
        guard ready else {
            close(descriptor)
            throw POSIXError(.EADDRINUSE)
        }
        port = UInt16(bigEndian: address.sin_port)
        DispatchQueue.global().async { [weak self] in
            defer { close(descriptor) }
            while self?.lock.withLock({ self?.stopped }) == false {
                var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
                guard poll(&ready, 1, 50) > 0 else { continue }
                let client = accept(descriptor, nil, nil)
                guard client >= 0 else { return }
                var buffer = [UInt8](repeating: 0, count: 8192)
                let received = read(client, &buffer, buffer.count)
                self?.lock.withLock { self?.count += 1 }
                let response = respond(String(decoding: buffer.prefix(max(0, received)), as: UTF8.self))
                _ = response.withCString { write(client, $0, strlen($0)) }
                close(client)
            }
        }
    }

    func stop() { lock.withLock { stopped = true } }
}
