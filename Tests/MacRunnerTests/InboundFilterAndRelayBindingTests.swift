import Darwin
import Foundation
import XCTest
@testable import MacRunner

/// Defensive regression tests for UserspacePacketFilter inbound guest protection and
/// authenticated egress relay nodeId binding.
final class InboundFilterAndRelayBindingTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ditto-inbound-relay-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    func testInboundFilterBlocksDHCPBroadcastMulticastLoopbackAndRogueDNS() throws {
        let bridge = try UserspaceNetworkBridge(
            config: UserspaceNetworkBridgeConfig(allowedRelayDNSServers: ["1.1.1.1", "2606:4700:4700::1111"])
        )
        defer { bridge.stop() }
        try bridge.start()

        XCTAssertTrue(bridge.deliverInboundRelayFrame(ipv4TCP(srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 443, dstPort: 50000)))
        XCTAssertTrue(bridge.deliverInboundRelayFrame(ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 53, dstPort: 51234)), "Allowlisted IPv4 DNS reply")
        XCTAssertTrue(bridge.deliverInboundRelayFrame(ipv6UDP(srcIP: "2606:4700:4700::1111", dstIP: "2001:db8::10", srcPort: 53, dstPort: 51234)), "Allowlisted IPv6 DNS reply")

        let hostile: [(String, Data)] = [
            ("DHCPv4 server reply unicast (67->68)", ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 67, dstPort: 68)),
            ("DHCPv4 server reply broadcast (67->68)", ipv4UDP(dstMAC: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], srcIP: [1, 1, 1, 1], dstIP: [255, 255, 255, 255], srcPort: 67, dstPort: 68)),
            ("DHCPv4 client port dst 67", ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 50000, dstPort: 67)),
            ("Broadcast MAC IPv4 TCP", ipv4TCP(dstMAC: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 443, dstPort: 50000)),
            ("Multicast MAC IPv4 UDP", ipv4UDP(dstMAC: [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB], srcIP: [1, 1, 1, 1], dstIP: [224, 0, 0, 251], srcPort: 5353, dstPort: 5353)),
            ("IPv4 loopback destination 127.0.0.1", ipv4TCP(srcIP: [1, 1, 1, 1], dstIP: [127, 0, 0, 1], srcPort: 443, dstPort: 8080)),
            ("IPv4 link-local destination 169.254.169.254", ipv4TCP(srcIP: [1, 1, 1, 1], dstIP: [169, 254, 169, 254], srcPort: 443, dstPort: 80)),
            ("IPv4 broadcast destination 255.255.255.255", ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [255, 255, 255, 255], srcPort: 443, dstPort: 50000)),
            ("IPv4 multicast destination 224.0.0.251", ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [224, 0, 0, 251], srcPort: 443, dstPort: 50000)),
            ("mDNS UDP 5353", ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 5353, dstPort: 5353)),
            ("LLMNR UDP 5355", ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 50000, dstPort: 5355)),
            ("SSDP UDP 1900", ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 1900, dstPort: 1900)),
            ("NetBIOS UDP 137", ipv4UDP(srcIP: [1, 1, 1, 1], dstIP: [198, 18, 0, 10], srcPort: 137, dstPort: 50000)),
            ("Non-allowlisted UDP DNS response (8.8.8.8:53)", ipv4UDP(srcIP: [8, 8, 8, 8], dstIP: [198, 18, 0, 10], srcPort: 53, dstPort: 51234)),
            ("Non-allowlisted TCP DoT response (8.8.8.8:853)", ipv4TCP(srcIP: [8, 8, 8, 8], dstIP: [198, 18, 0, 10], srcPort: 853, dstPort: 51234)),
            ("DHCPv6 server reply (547->546)", ipv6UDP(srcIP: "2606:4700:4700::1111", dstIP: "2001:db8::10", srcPort: 547, dstPort: 546)),
            ("IPv6 unspecified destination ::", ipv6UDP(srcIP: "2606:4700:4700::1111", dstIP: "::", srcPort: 443, dstPort: 50000)),
            ("IPv6 loopback destination ::1", ipv6UDP(srcIP: "2606:4700:4700::1111", dstIP: "::1", srcPort: 443, dstPort: 50000)),
            ("IPv6 link-local destination fe80::1", ipv6UDP(srcIP: "2606:4700:4700::1111", dstIP: "fe80::1", srcPort: 443, dstPort: 50000)),
            ("IPv6 multicast destination ff02::fb", ipv6UDP(srcIP: "2606:4700:4700::1111", dstIP: "ff02::fb", srcPort: 5353, dstPort: 5353)),
            ("IPv6 IPv4-mapped loopback ::ffff:127.0.0.1", ipv6UDP(srcIP: "2606:4700:4700::1111", dstIP: "::ffff:127.0.0.1", srcPort: 443, dstPort: 50000)),
            ("IPv6 multicast MAC", ipv6UDP(dstMAC: [0x33, 0x33, 0x00, 0x00, 0x00, 0xFB], srcIP: "2606:4700:4700::1111", dstIP: "2001:db8::10", srcPort: 443, dstPort: 50000)),
            ("Non-allowlisted IPv6 UDP DNS response", ipv6UDP(srcIP: "2001:4860:4860::8888", dstIP: "2001:db8::10", srcPort: 53, dstPort: 51234)),
            ("Non-allowlisted IPv6 TCP DoT response", ipv6TCP(srcIP: "2001:4860:4860::8888", dstIP: "2001:db8::10", srcPort: 853, dstPort: 51234)),
        ]

        for (label, frame) in hostile {
            XCTAssertFalse(bridge.deliverInboundRelayFrame(frame), "Hostile inbound frame must be dropped: \(label)")
        }
        XCTAssertEqual(bridge.stats.inboundFrames, 3)
    }

    func testRelayPingFailsClosedOnMismatchedOrEmptyNodeId() throws {
        let (caPath, certPath, keyPath) = try generateLoopbackCertBundle()
        let trustAnchors = try DittoEgressRelayClient.loadCertificates(fromPEMOrDERFileAt: caPath)

        for badNodeId in ["node-spoofed", "", "   "] {
            let relay = try MismatchedPongTLSRelay(certPath: certPath, keyPath: keyPath, authNodeId: "node-expected", pongNodeId: badNodeId)
            defer { relay.stop() }

            let client = DittoEgressRelayClient(endpoint: "tls://127.0.0.1:\(relay.port)", tlsTrustAnchors: trustAnchors)
            defer { client.disconnect() }

            let auth = try client.connectAndAuthenticate(sessionToken: "session-token", timeoutSeconds: 5)
            XCTAssertEqual(auth.nodeId, "node-expected")

            XCTAssertThrowsError(try client.ping(timeoutSeconds: 5), "ping() must fail closed when pong.nodeId is \(badNodeId.debugDescription)") { error in
                guard case EgressRelayError.protocolError = error else {
                    XCTFail("Expected protocolError, got \(error)")
                    return
                }
            }
            XCTAssertFalse(client.isConnected, "Client must disconnect fail-closed on nodeId mismatch")
        }

        // Whitespace-padded matching nodeIds normalize consistently with auth_ok.
        let paddedRelay = try MismatchedPongTLSRelay(certPath: certPath, keyPath: keyPath, authNodeId: " node-expected ", pongNodeId: " node-expected ")
        defer { paddedRelay.stop() }
        let paddedClient = DittoEgressRelayClient(endpoint: "tls://127.0.0.1:\(paddedRelay.port)", tlsTrustAnchors: trustAnchors)
        defer { paddedClient.disconnect() }
        let paddedAuth = try paddedClient.connectAndAuthenticate(sessionToken: "session-token", timeoutSeconds: 5)
        XCTAssertEqual(paddedAuth.nodeId, "node-expected")
        let paddedPong = try paddedClient.ping(timeoutSeconds: 5)
        XCTAssertEqual(paddedPong.nodeId, "node-expected")
    }

    // MARK: - Helpers

    private func ethernet(dstMAC: [UInt8] = [2, 0, 0, 0, 0, 1], type: UInt16, payload: [UInt8]) -> Data {
        Data(dstMAC + [2, 0, 0, 0, 0, 2, UInt8(type >> 8), UInt8(type & 0xFF)] + payload)
    }

    private func ipv4UDP(dstMAC: [UInt8] = [2, 0, 0, 0, 0, 1], srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16) -> Data {
        var pkt = [UInt8](repeating: 0, count: 28)
        pkt[0] = 0x45; pkt[3] = 28; pkt[8] = 64; pkt[9] = 17
        pkt.replaceSubrange(12..<16, with: srcIP)
        pkt.replaceSubrange(16..<20, with: dstIP)
        pkt[20] = UInt8(srcPort >> 8); pkt[21] = UInt8(srcPort & 0xFF)
        pkt[22] = UInt8(dstPort >> 8); pkt[23] = UInt8(dstPort & 0xFF)
        pkt[25] = 8
        return ethernet(dstMAC: dstMAC, type: 0x0800, payload: pkt)
    }

    private func ipv4TCP(dstMAC: [UInt8] = [2, 0, 0, 0, 0, 1], srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16) -> Data {
        var pkt = [UInt8](repeating: 0, count: 40)
        pkt[0] = 0x45; pkt[3] = 40; pkt[8] = 64; pkt[9] = 6
        pkt.replaceSubrange(12..<16, with: srcIP)
        pkt.replaceSubrange(16..<20, with: dstIP)
        pkt[20] = UInt8(srcPort >> 8); pkt[21] = UInt8(srcPort & 0xFF)
        pkt[22] = UInt8(dstPort >> 8); pkt[23] = UInt8(dstPort & 0xFF)
        pkt[32] = 0x50
        return ethernet(dstMAC: dstMAC, type: 0x0800, payload: pkt)
    }

    private func ipv6UDP(dstMAC: [UInt8] = [2, 0, 0, 0, 0, 1], srcIP: String, dstIP: String, srcPort: UInt16, dstPort: UInt16) -> Data {
        let s = Array(UserspacePacketFilter.parseIPv6(srcIP)!)
        let d = Array(UserspacePacketFilter.parseIPv6(dstIP)!)
        var pkt = [UInt8](repeating: 0, count: 48)
        pkt[0] = 0x60; pkt[5] = 8; pkt[6] = 17; pkt[7] = 64
        pkt.replaceSubrange(8..<24, with: s)
        pkt.replaceSubrange(24..<40, with: d)
        pkt[40] = UInt8(srcPort >> 8); pkt[41] = UInt8(srcPort & 0xFF)
        pkt[42] = UInt8(dstPort >> 8); pkt[43] = UInt8(dstPort & 0xFF)
        pkt[45] = 8
        return ethernet(dstMAC: dstMAC, type: 0x86DD, payload: pkt)
    }

    private func ipv6TCP(dstMAC: [UInt8] = [2, 0, 0, 0, 0, 1], srcIP: String, dstIP: String, srcPort: UInt16, dstPort: UInt16) -> Data {
        let s = Array(UserspacePacketFilter.parseIPv6(srcIP)!)
        let d = Array(UserspacePacketFilter.parseIPv6(dstIP)!)
        var pkt = [UInt8](repeating: 0, count: 60)
        pkt[0] = 0x60; pkt[5] = 20; pkt[6] = 6; pkt[7] = 64
        pkt.replaceSubrange(8..<24, with: s)
        pkt.replaceSubrange(24..<40, with: d)
        pkt[40] = UInt8(srcPort >> 8); pkt[41] = UInt8(srcPort & 0xFF)
        pkt[42] = UInt8(dstPort >> 8); pkt[43] = UInt8(dstPort & 0xFF)
        pkt[52] = 0x50
        return ethernet(dstMAC: dstMAC, type: 0x86DD, payload: pkt)
    }

    private func generateLoopbackCertBundle() throws -> (caCert: String, serverCert: String, serverKey: String) {
        let dir = tempDir.appendingPathComponent("tls-relay-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        func p(_ f: String) -> String { dir.appendingPathComponent(f).path }
        try "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
            .write(toFile: p("ext.cnf"), atomically: true, encoding: .utf8)
        let ecKey = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve", "-nodes"]
        for args in [
            ["req", "-x509"] + ecKey + ["-keyout", p("ca.key"), "-out", p("ca.pem"), "-days", "2", "-sha256",
             "-subj", "/CN=Test Relay Root", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"],
            ["req", "-new"] + ecKey + ["-keyout", p("srv.key"), "-out", p("srv.csr"), "-subj", "/CN=127.0.0.1"],
            ["x509", "-req", "-in", p("srv.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"), "-CAcreateserial",
             "-out", p("srv.pem"), "-days", "2", "-sha256", "-extfile", p("ext.cnf")]
        ] {
            let res = HostSecurityVerifier.runTool("/usr/bin/openssl", arguments: args, timeoutSeconds: 10)
            XCTAssertEqual(res.exitCode, 0, res.output)
        }
        return (p("ca.pem"), p("srv.pem"), p("srv.key"))
    }
}

private final class MismatchedPongTLSRelay {
    let port: UInt16
    private let process: Process

    init(certPath: String, keyPath: String, authNodeId: String, pongNodeId: String) throws {
        let script = """
        import json, socket, ssl, struct, sys, time
        cert, key, auth_nid, pong_nid = sys.argv[1:5]
        def read_exact(conn, n):
            buf = b""
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk: return None
                buf += chunk
            return buf
        def write_frame(conn, payload):
            conn.sendall(struct.pack("!I", len(payload)) + payload)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(4)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert, keyfile=key)
        print(sock.getsockname()[1], flush=True)
        conn, _ = sock.accept()
        tls = ctx.wrap_socket(conn, server_side=True)
        while True:
            hdr = read_exact(tls, 4)
            if not hdr: break
            length = struct.unpack("!I", hdr)[0]
            body = read_exact(tls, length)
            if not body: break
            msg = json.loads(body.decode())
            if msg.get("type") == "auth":
                write_frame(tls, json.dumps({"type": "auth_ok", "nodeId": auth_nid, "expiresAt": int(time.time()) + 300}).encode())
            elif msg.get("type") == "ping":
                write_frame(tls, json.dumps({"type": "pong", "nodeId": pong_nid, "forwardedFrames": 0, "droppedFrames": 0}).encode())
        tls.close()
        sock.close()
        """
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = ["-u", "-c", script, certPath, keyPath, authNodeId, pongNodeId]
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        self.process = proc

        var lineData = Data()
        while true {
            let chunk = outPipe.fileHandleForReading.readData(ofLength: 1)
            if chunk.isEmpty || chunk[0] == 0x0A { break }
            lineData.append(chunk)
        }
        guard let portStr = String(data: lineData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              let port = UInt16(portStr) else {
            proc.terminate()
            throw POSIXError(.ECONNREFUSED)
        }
        self.port = port
    }

    func stop() {
        if process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
    }
}
