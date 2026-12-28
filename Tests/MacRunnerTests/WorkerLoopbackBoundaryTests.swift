import Darwin
import Foundation
import XCTest
@testable import MacRunner

/// The installed worker daemon answers local clients. It must not be able to reach other local services.
final class WorkerLoopbackBoundaryTests: XCTestCase {
    private let config = WorkerSandboxConfig(allowLoopbackIPC: true)

    func testSandboxedDaemonCannotConnectToOtherLocalServices() throws {
        let (descriptor, port) = try listen()
        defer { close(descriptor) }
        let connect = ["-z", "-w", "2", "127.0.0.1", String(port)]
        XCTAssertTrue(try ProcessExecutor.run("/usr/bin/nc", arguments: connect).succeeded, "The service must be reachable outside the sandbox")
        let blocked = try WorkerSandbox.runSandboxed(
            profileContent: try WorkerSandbox.generateSeatbeltProfile(config: config), executablePath: "/usr/bin/nc", arguments: connect
        )
        XCTAssertNotEqual(blocked.exitCode, 0, "The sandboxed daemon reached another local service")
    }

    func testSandboxedDaemonStillAnswersLocalClients() async throws {
        let profile = try WorkerSandbox.generateSeatbeltProfile(config: config)
        var seen = (server: "", client: "")
        // Another process can take the free port before the server does, so try a few.
        for _ in 0..<3 where !seen.client.contains("welcome") {
            seen = try await greetSandboxedServer(profile: profile)
        }
        XCTAssertTrue(seen.server.contains("hello"), "Server saw: \(seen.server)")
        XCTAssertTrue(seen.client.contains("welcome"), "Client saw: \(seen.client)")
    }

    /// What a sandboxed server and a client outside the sandbox received from each other.
    private func greetSandboxedServer(profile: String) async throws -> (server: String, client: String) {
        let (descriptor, port) = try listen()
        close(descriptor)
        async let server = Task.detached {
            try WorkerSandbox.runSandboxed(
                profileContent: profile, executablePath: "/bin/bash",
                arguments: ["-c", "echo welcome | /usr/bin/nc -l 127.0.0.1 \(port)"]
            )
        }.value
        var client = ""
        for _ in 0..<50 {
            let sent = try ProcessExecutor.run("/bin/bash", arguments: ["-c", "echo hello | /usr/bin/nc -w 1 127.0.0.1 \(port)"])
            client = sent.output
            if sent.succeeded { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        return (try await server.output, client)
    }

    func testPacketFilterAllowsClientsInButNoLocalConnectionsOut() throws {
        let rules = try WorkerSandbox.generateWorkerPFEgressRules(config: config).split(separator: "\n").filter { !$0.hasPrefix("#") }
        XCTAssertFalse(rules.contains { $0.hasPrefix("pass out") && $0.contains("127.0.0.1") }, "\(rules)")
        XCTAssertTrue(rules.contains { $0.hasPrefix("pass in quick on lo0") && $0.hasSuffix("keep state") }, "\(rules)")
        XCTAssertEqual(rules.last, "block drop out quick proto { tcp udp } user _dittocompute")
        let closed = try WorkerSandbox.generateWorkerPFEgressRules(config: WorkerSandboxConfig())
        XCTAssertFalse(closed.contains("lo0"))
    }

    /// A listening socket on a free loopback port.
    private func listen() throws -> (descriptor: Int32, port: UInt16) {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw POSIXError(.EMFILE) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ready = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(descriptor, $0, length) == 0 && Darwin.listen(descriptor, 8) == 0 && getsockname(descriptor, $0, &length) == 0
            }
        }
        guard ready else {
            close(descriptor)
            throw POSIXError(.EADDRNOTAVAIL)
        }
        return (descriptor, UInt16(bigEndian: address.sin_port))
    }
}
