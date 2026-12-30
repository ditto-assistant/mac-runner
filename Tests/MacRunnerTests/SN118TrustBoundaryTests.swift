import CryptoKit
import Darwin
import Foundation
import Security
import XCTest
@testable import MacRunner

/// Defensive regression tests for SN118NodeClient and WorkerDaemon SN118 trust boundaries.
final class SN118TrustBoundaryTests: XCTestCase {
    private var tempDir: URL!
    private let validHotkey = "5CLUBKGj51rvKT4N2QbCQYsDjJtvp6ZMCapTo2Di6mgV3bVR"

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ditto-sn118-trust-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    func testPublicPoolWorkerDaemonRejectsPlaintextSN118BaseURL() throws {
        let config = WorkerDaemonConfig(
            backendURL: URL(string: "https://api.heyditto.ai")!,
            apiToken: "ditto_test_token_value",
            accessPolicy: .publicPool,
            driver: .virtualization,
            leaseRoot: tempDir.appendingPathComponent("leases-http").path,
            allowDevAttestation: true,
            sn118Hotkey: validHotkey,
            sn118BaseURL: URL(string: "http://127.0.0.1:18080")!
        )
        XCTAssertThrowsError(
            try WorkerDaemon(config: config, logger: { _ in }),
            "public_pool WorkerDaemon must reject plaintext http://127.0.0.1 sn118BaseURL"
        )
    }

    func testWorkerDaemonRejectsNewlineInjectedSN118Hotkey() throws {
        let injectedHotkey = "\(validHotkey)\nsequence=999999999999\nchallenge=\(String(repeating: "a", count: 64))"
        let config = WorkerDaemonConfig(
            backendURL: URL(string: "https://api.heyditto.ai")!,
            apiToken: "ditto_test_token_value",
            accessPolicy: .publicPool,
            driver: .virtualization,
            leaseRoot: tempDir.appendingPathComponent("leases-hk").path,
            allowDevAttestation: true,
            sn118Hotkey: injectedHotkey
        )
        XCTAssertThrowsError(
            try WorkerDaemon(config: config, logger: { _ in }),
            "WorkerDaemon must reject invalid/newline-injected sn118Hotkey"
        )
    }

    func testSN118ClientRejectsNewlineInjectedHotkeyInSignedHeartbeat() async throws {
        let injectedHotkey = "\(validHotkey)\nsequence=999999999999\nchallenge=\(String(repeating: "a", count: 64))"
        let service = HardwareAttestationService(
            storageDirectory: tempDir.appendingPathComponent("att-key"),
            forceSoftwareFallback: true
        )
        let client = SN118NodeClient(hotkey: injectedHotkey, attestationService: service)
        do {
            let beat = try await client.signedHeartbeat(availableSlots: 1, maxSlots: 2)
            XCTFail("SN118NodeClient must not sign newline-injected hotkey (got \(String(decoding: beat.signingData, as: UTF8.self).split(separator: "\n").count) lines)")
        } catch {
            // Expected after fix.
        }
    }

    func testSN118ClientRejectsNonHTTPSNonLoopbackAddressEvenInOwnerMode() async throws {
        let service = HardwareAttestationService(
            storageDirectory: tempDir.appendingPathComponent("att-key-2"),
            forceSoftwareFallback: true
        )
        let client = SN118NodeClient(
            baseURL: URL(string: "http://api.dittobench.ai")!,
            hotkey: validHotkey,
            attestationService: service
        )
        do {
            _ = try await client.heartbeat(availableSlots: 1, maxSlots: 2)
            XCTFail("Must reject plaintext non-loopback http:// URL")
        } catch {
            // Expected.
        }
    }

    func testSN118SessionConfigurationEnforcesTLS12AndDisablesProxyWhenPinned() throws {
        let roots = try SystemTrust.rootCertificates()
        let pinnedConfig = SN118NodeClient.makeSessionConfiguration(timeout: 10, trustAnchors: roots)
        XCTAssertEqual(pinnedConfig.tlsMinimumSupportedProtocolVersion, .TLSv12)
        XCTAssertEqual(pinnedConfig.requestCachePolicy, .reloadIgnoringLocalAndRemoteCacheData)
        XCTAssertNotNil(pinnedConfig.connectionProxyDictionary)
        XCTAssertTrue(pinnedConfig.connectionProxyDictionary?.isEmpty == true)

        let unpinnedConfig = SN118NodeClient.makeSessionConfiguration(timeout: 10, trustAnchors: nil)
        XCTAssertEqual(unpinnedConfig.tlsMinimumSupportedProtocolVersion, .TLSv12)
    }

    func testSN118ClientPinnedTrustAnchorsRejectUntrustedCAAndPlaintextLoopback() async throws {
        let (caAPath, serverCertPath, serverKeyPath) = try generateLoopbackCertBundle(name: "ca-a")
        let (caBPath, _, _) = try generateLoopbackCertBundle(name: "ca-b")

        let caACerts = try DittoEgressRelayClient.loadCertificates(fromPEMOrDERFileAt: caAPath)
        let caBCerts = try DittoEgressRelayClient.loadCertificates(fromPEMOrDERFileAt: caBPath)

        let challenge = String(repeating: "ab", count: 32)
        let server = try LocalSN118TLSServer(certPath: serverCertPath, keyPath: serverKeyPath, challenge: challenge)
        defer { server.stop() }

        let service = HardwareAttestationService(
            storageDirectory: tempDir.appendingPathComponent("att-tls"),
            forceSoftwareFallback: true
        )
        let caps = HardwareProbeService.collectCapabilities(activeVMSlots: 0, configuredMaxVMSlots: 2, operatingMode: .dedicated)

        let plaintextClient = SN118NodeClient(
            baseURL: URL(string: "http://127.0.0.1:\(server.port)")!,
            hotkey: validHotkey,
            attestationService: service,
            trustAnchors: caACerts,
            allowPlaintextLoopback: false
        )
        do {
            try await plaintextClient.heartbeat(availableSlots: 1, maxSlots: 2)
            XCTFail("SN118NodeClient must refuse plaintext http://127.0.0.1 when allowPlaintextLoopback is false")
        } catch WorkerDaemonError.invalidBackendURL {
            // Expected.
        }

        let wrongRootClient = SN118NodeClient(
            baseURL: URL(string: "https://127.0.0.1:\(server.port)")!,
            hotkey: validHotkey,
            attestationService: service,
            timeout: 5,
            trustAnchors: caBCerts,
            allowPlaintextLoopback: false
        )
        let attestCalledBox = SN118LockedCounter()
        do {
            try await wrongRootClient.register(capabilities: caps, availableSlots: 1, maxSlots: 2) { issued in
                attestCalledBox.increment()
                return try service.attest(capabilities: caps, challengeNonce: issued)
            }
            XCTFail("SN118NodeClient must reject TLS certificate not chaining to pinned trustAnchors")
        } catch {
            XCTAssertEqual(attestCalledBox.value, 0, "attest() must never run for an untrusted challenge server")
        }

        let pinnedClient = SN118NodeClient(
            baseURL: URL(string: "https://127.0.0.1:\(server.port)")!,
            hotkey: validHotkey,
            attestationService: service,
            timeout: 5,
            trustAnchors: caACerts,
            allowPlaintextLoopback: false
        )
        try await pinnedClient.register(capabilities: caps, availableSlots: 1, maxSlots: 2) { issued in
            XCTAssertEqual(issued, challenge)
            attestCalledBox.increment()
            return try service.attest(capabilities: caps, challengeNonce: issued)
        }
        let registered = await pinnedClient.isRegistered
        XCTAssertTrue(registered)
        XCTAssertEqual(attestCalledBox.value, 1)
    }

    private func generateLoopbackCertBundle(name: String) throws -> (caCert: String, serverCert: String, serverKey: String) {
        let dir = tempDir.appendingPathComponent("tls-\(name)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        func p(_ f: String) -> String { dir.appendingPathComponent(f).path }
        try "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
            .write(toFile: p("ext.cnf"), atomically: true, encoding: .utf8)
        let ecKey = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve", "-nodes"]
        for args in [
            ["req", "-x509"] + ecKey + ["-keyout", p("ca.key"), "-out", p("ca.pem"), "-days", "2", "-sha256",
             "-subj", "/CN=Test SN118 Root \(name)", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"],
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

private final class SN118LockedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int { lock.withLock { count } }
    func increment() { lock.withLock { count += 1 } }
}

private final class LocalSN118TLSServer {
    let port: UInt16
    private let process: Process

    init(certPath: String, keyPath: String, challenge: String) throws {
        let script = """
        import http.server, json, ssl, sys
        challenge = sys.argv[3]
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self.rfile.read(length)
                body = json.dumps({"challenge": challenge} if self.path.endswith("/challenge") else {"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=sys.argv[1], keyfile=sys.argv[2])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        print(srv.server_address[1], flush=True)
        srv.serve_forever()
        """
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = ["-u", "-c", script, certPath, keyPath, challenge]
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
