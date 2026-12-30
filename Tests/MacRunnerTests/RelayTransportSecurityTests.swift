import Darwin
import Foundation
import XCTest
@testable import MacRunner

/// Guest traffic must only ever leave over verified TLS, on the worker's authenticated session.
final class RelayTransportSecurityTests: XCTestCase {
    // MARK: - Transport

    func testDefaultRelayAndControlPlaneEndpointsUseOwnedDittoCloudDomain() throws {
        XCTAssertEqual(EgressTunnelConfig.defaultDittoRelayEndpoint, "egress.dittocloud.ai:443")
        XCTAssertEqual(EgressTunnelConfig.defaultDittoRelay.endpoint, "egress.dittocloud.ai:443")
        XCTAssertEqual(WorkerSandboxConfig.defaultEgressRelayEndpoint, "egress.dittocloud.ai:443")
        XCTAssertEqual(WorkerSandboxConfig.defaultControlPlaneHost, "api.dittocloud.ai")
        XCTAssertEqual(WorkerSandboxConfig.defaultControlPlaneEndpoint, "api.dittocloud.ai:443")
        XCTAssertEqual(MockEgressRelayTransport().endpoint, "egress.dittocloud.ai:443")

        let sandboxDefaults = WorkerSandboxConfig()
        XCTAssertFalse(sandboxDefaults.egressRelayEndpoint.contains("ditto.network"))
        XCTAssertFalse(sandboxDefaults.controlPlaneEndpoint.contains("ditto.network"))

        let profile = try WorkerSandbox.generateSeatbeltProfile(config: sandboxDefaults)
        XCTAssertFalse(profile.contains("ditto.network"))

        let daemonBundle = try WorkerSandbox.generateDaemonBundle(config: sandboxDefaults)
        XCTAssertTrue(daemonBundle.pfEgressRules.contains("egress.dittocloud.ai"))
        XCTAssertTrue(daemonBundle.pfEgressRules.contains("api.dittocloud.ai"))
        XCTAssertFalse(daemonBundle.pfEgressRules.contains("ditto.network"))
        XCTAssertTrue(daemonBundle.launchDaemonPlist.contains("egress.dittocloud.ai:443"))
        XCTAssertFalse(daemonBundle.launchDaemonPlist.contains("ditto.network"))
        XCTAssertFalse(daemonBundle.seatbeltProfile.contains("ditto.network"))
    }

    func testRelayWithoutASchemeNeverFallsBackToPlaintext() throws {
        let listener = try PlainListener()
        defer { listener.close() }
        // Same form as the default relay endpoint, "egress.dittocloud.ai:443".
        let client = DittoEgressRelayClient(endpoint: "127.0.0.1:\(listener.port)")
        XCTAssertThrowsError(try client.connect(timeoutSeconds: 2))
        XCTAssertFalse(client.isConnected)

        let explicit = DittoEgressRelayClient(endpoint: "tcp://127.0.0.1:\(listener.port)")
        XCTAssertNoThrow(try explicit.connect(timeoutSeconds: 2))
        explicit.disconnect()

        for remote in ["tcp://egress.dittocloud.ai:443", "tcp://192.0.2.1:443", "tcp://127.0.0.1.example.com:443"] {
            XCTAssertThrowsError(try DittoEgressRelayClient(endpoint: remote).connect(timeoutSeconds: 1)) { error in
                XCTAssertTrue(error.localizedDescription.contains("only allowed on loopback"), "\(remote): \(error)")
            }
        }
    }

    // MARK: - Address filter

    func testAddressesThatHideABlockedDestinationAreBlocked() throws {
        let v4 = ["198.18.0.1", "198.19.255.254", "192.0.0.170", "192.88.99.1"]
        for address in v4 {
            let value = try XCTUnwrap(UserspacePacketFilter.parseIPv4(address))
            XCTAssertNotNil(UserspacePacketFilter.classifyBlockedIPv4(value), address)
        }
        let v6 = ["::7f00:1", "::a9fe:a9fe", "::ffff:0:a9fe:a9fe", "2002:a9fe:a9fe::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "fec0::1"]
        for address in v6 {
            XCTAssertNotNil(UserspacePacketFilter.classifyBlockedIPv6(try bytes(address)), address)
        }
        // Ordinary addresses next to the blocked ranges stay reachable.
        for address in ["198.17.255.255", "198.20.0.1", "192.0.1.1", "192.88.98.1", "1.1.1.1"] {
            let value = try XCTUnwrap(UserspacePacketFilter.parseIPv4(address))
            XCTAssertNil(UserspacePacketFilter.classifyBlockedIPv4(value), address)
        }
        for address in ["2606:4700:4700::1111", "2001:4860:4860::8888", "2003::1"] {
            XCTAssertNil(UserspacePacketFilter.classifyBlockedIPv6(try bytes(address)), address)
        }

        let rules = try PacketFilterRuleGenerator.generateRules(for: .egressTunnelDefault)
        for cidr in ["198.18.0.0/15", "::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "2001::/32", "2002::/16", "fec0::/10", "240.0.0.0/4"] {
            XCTAssertTrue(rules.contains(cidr), cidr)
        }
    }

    // MARK: - VM relay session

    func testVMsRelayOnlyOverTheWorkersCurrentSession() throws {
        let hub = FakeRelayHub()
        let session = WorkerRelaySession(connector: hub.connect)
        XCTAssertFalse(session.isActive)
        XCTAssertThrowsError(try session.openTransport(), "No session, no network")

        session.update(credentials("first"))
        let vm = try session.openTransport()
        XCTAssertTrue(vm.isConnected)
        try vm.sendFrame(Data([1]))
        XCTAssertEqual(hub.connections.map(\.token), ["first"])

        // Renewal moves the running VM and closes its old connection.
        session.update(credentials("second"))
        XCTAssertTrue(waitUntil { hub.connections.count == 2 && !hub.connections[0].isConnected })
        try vm.sendFrame(Data([2]))
        XCTAssertEqual(hub.connections.map(\.sent), [1, 1])

        // Losing the session cuts the VM off at once; a new session reconnects it.
        session.clear()
        XCTAssertFalse(vm.isConnected)
        XCTAssertThrowsError(try vm.sendFrame(Data([3])))
        XCTAssertThrowsError(try session.openTransport())
        session.update(credentials("third"))
        XCTAssertTrue(waitUntil { vm.isConnected })

        // A stopped VM is never reconnected.
        vm.disconnect()
        session.update(credentials("fourth"))
        Thread.sleep(forTimeInterval: 0.1)
        XCTAssertFalse(vm.isConnected)
        XCTAssertFalse(hub.connections.contains(where: \.isConnected))

        session.update(credentials("expired", validFor: -1))
        XCTAssertFalse(session.isActive)
        XCTAssertThrowsError(try session.openTransport())
    }

    func testSlowRenewalCannotReviveAClearedSession() throws {
        let hub = FakeRelayHub()
        let session = WorkerRelaySession(connector: hub.connect)
        session.update(credentials("first"))
        let vm = try session.openTransport()

        hub.gate = DispatchSemaphore(value: 0)
        session.update(credentials("second"))
        XCTAssertTrue(waitUntil { hub.waiting == 1 })
        session.clear()
        hub.gate?.signal()
        XCTAssertTrue(waitUntil { hub.connections.count == 2 && !hub.connections[1].isConnected })
        XCTAssertFalse(vm.isConnected)
    }

    func testRenewingTwoVMsStaysWithinTheRelaySessionLimit() throws {
        let hub = FakeRelayHub()
        let session = WorkerRelaySession(connector: hub.connect)
        session.update(credentials("first"))
        let vms = [try session.openTransport(), try session.openTransport()]
        session.update(credentials("second"))
        XCTAssertTrue(waitUntil { hub.connections.count == 4 && hub.connections.filter(\.isConnected).count == 2 })
        XCTAssertTrue(vms.allSatisfy(\.isConnected))
        XCTAssertEqual(hub.mostOpenAtOnce, 3, "With the worker's own session this must not pass the limit of 4")
    }

    func testRenewalKeepsRetryingAndAStartSurvivesARenewal() throws {
        let hub = FakeRelayHub()
        let session = WorkerRelaySession(connector: hub.connect, retryDelay: 0.01)
        session.update(credentials("first"))
        let vm = try session.openTransport()

        hub.failuresLeft = 5
        session.update(credentials("second"))
        XCTAssertTrue(waitUntil { hub.connections.map(\.token) == ["first", "second"] })
        XCTAssertTrue(waitUntil { !hub.connections[0].isConnected && vm.isConnected })

        // The worker renews while another VM is connecting: that VM ends up on the new session.
        let gate = DispatchSemaphore(value: 0)
        hub.gate = gate
        let opened = expectation(description: "second VM connected")
        DispatchQueue.global().async {
            if (try? session.openTransport())?.isConnected == true { opened.fulfill() }
        }
        XCTAssertTrue(waitUntil { hub.waiting == 1 })
        hub.gate = nil
        session.update(credentials("third"))
        gate.signal()
        wait(for: [opened], timeout: 3)
        XCTAssertTrue(waitUntil { hub.connections.filter(\.isConnected).allSatisfy { $0.token == "third" } })
    }

    func testVirtualizationWorkerRefusesToStartAVMWithoutASession() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("relay-vm-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let image = directory.appendingPathComponent("base.img")
        try Data("macos-base".utf8).write(to: image)
        let manager = MacOSVMManager(
            driver: InMemoryVMDriver(),
            cloneManager: APFSCloneManager(rootDirectory: directory.appendingPathComponent("vms")),
            applyNetworkRulesDryRun: true,
            hostPhysicalCPUs: 16,
            hostMemoryBytes: 64 * 1_073_741_824
        )
        let session = WorkerRelaySession(connector: FakeRelayHub().connect)
        let executor = try VirtualizationWorkerExecutor(baseImagePath: image.path, vmManager: manager, relaySession: session)
        let job = MacComputeJobView(id: "j", leaseId: "lease-1", nodeId: "n", kind: "start_vm", payload: .object([:]))

        let refused = await executor.execute(job: job)
        XCTAssertEqual(refused.status, "failed")
        let created = await manager.listVMs()
        XCTAssertTrue(created.isEmpty)

        session.update(credentials("live"))
        let started = await executor.execute(job: job)
        XCTAssertEqual(started.status, "completed", started.error ?? "")
        await executor.cleanupAllLeases()
    }

    // MARK: - Helpers

    private func credentials(_ token: String, validFor seconds: TimeInterval = 60) -> WorkerRelaySession.Credentials {
        .init(endpoint: "relay.test:443", sessionToken: token, expiresAt: Date().addingTimeInterval(seconds), trustAnchors: nil, timeoutSeconds: 1)
    }

    private func waitUntil(_ condition: () -> Bool) -> Bool {
        for _ in 0..<300 {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return false
    }

    private func bytes(_ address: String) throws -> [UInt8] {
        var value = in6_addr()
        guard inet_pton(AF_INET6, address, &value) == 1 else { throw POSIXError(.EINVAL) }
        return withUnsafeBytes(of: &value) { Array($0) }
    }
}

private final class FakeRelayHub: @unchecked Sendable {
    private let lock = NSLock()
    private var opened: [FakeRelay] = []
    private var waitingCount = 0
    private var gateValue: DispatchSemaphore?
    private var failures = 0
    private var peak = 0

    var connections: [FakeRelay] { lock.withLock { opened } }
    var waiting: Int { lock.withLock { waitingCount } }
    var gate: DispatchSemaphore? {
        get { lock.withLock { gateValue } }
        set { lock.withLock { gateValue = newValue } }
    }

    var mostOpenAtOnce: Int { lock.withLock { peak } }
    var failuresLeft: Int {
        get { lock.withLock { failures } }
        set { lock.withLock { failures = newValue } }
    }

    @Sendable func connect(_ credentials: WorkerRelaySession.Credentials) throws -> any EgressRelayTransport {
        let fails = lock.withLock {
            guard failures > 0 else { return false }
            failures -= 1
            return true
        }
        if fails { throw POSIXError(.ECONNREFUSED) }
        if let gate {
            lock.withLock { waitingCount += 1 }
            gate.wait()
        }
        let relay = FakeRelay(token: credentials.sessionToken)
        lock.withLock {
            opened.append(relay)
            peak = max(peak, opened.filter(\.isConnected).count)
        }
        Thread.sleep(forTimeInterval: 0.02)
        return relay
    }
}

private final class FakeRelay: EgressRelayTransport, @unchecked Sendable {
    let endpoint = "relay.test:443"
    let token: String
    private let lock = NSLock()
    private var open = true
    private var frames = 0

    init(token: String) { self.token = token }

    var isConnected: Bool { lock.withLock { open } }
    var sent: Int { lock.withLock { frames } }
    func sendFrame(_ frame: Data) throws { lock.withLock { frames += 1 } }
    func receiveFrame() -> Data? { nil }
    func disconnect() { lock.withLock { open = false } }
}

/// Accepts TCP connections and never answers a TLS handshake with one.
private final class PlainListener {
    let port: UInt16
    private let fd: Int32

    init() throws {
        fd = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let descriptor = fd
        let bound = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, length) == 0 && listen(descriptor, 8) == 0 && getsockname(descriptor, $0, &length) == 0
            }
        }
        guard bound else { throw POSIXError(.EADDRINUSE) }
        port = UInt16(bigEndian: address.sin_port)
        DispatchQueue.global().async {
            while true {
                let client = accept(descriptor, nil, nil)
                guard client >= 0 else { return }
                _ = "plain\r\n".withCString { write(client, $0, 7) }
                Darwin.close(client)
            }
        }
    }

    func close() { Darwin.close(fd) }
}
