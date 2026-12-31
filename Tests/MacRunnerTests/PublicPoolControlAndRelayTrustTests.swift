import Darwin
import Foundation
import Security
import XCTest
@testable import MacRunner

/// Regression tests verifying `public_pool` control-plane proxy/challenge isolation,
/// cross-node job refusal, per-VM egress relay `nodeId`/expiry enforcement, and fail-closed
/// empty TLS anchor handling.
final class PublicPoolControlAndRelayTrustTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = URL(fileURLWithPath: "/private/tmp")
            .appendingPathComponent("mr-pubpool-trust-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    func testPublicPoolWorkerRefusesJobsIssuedForAnotherNode() {
        for kind in ["start_vm", "stop_vm", "delete_vm", "exec"] {
            let foreignJob = MacComputeJobView(
                id: "job-\(kind)",
                leaseId: "lease-1",
                nodeId: "node-other",
                kind: kind,
                requester: nil
            )
            XCTAssertNotNil(
                WorkerDaemon.ownerOnlyRefusal(
                    for: foreignJob,
                    nodeId: "node-self",
                    ownerUserId: nil,
                    accessPolicy: .publicPool
                ),
                "public_pool worker must refuse '\(kind)' job issued for another nodeId"
            )
        }

        let ownJob = MacComputeJobView(
            id: "job-own",
            leaseId: "lease-1",
            nodeId: "node-self",
            kind: "start_vm",
            requester: nil
        )
        XCTAssertNil(
            WorkerDaemon.ownerOnlyRefusal(
                for: ownJob,
                nodeId: "node-self",
                ownerUserId: nil,
                accessPolicy: .publicPool
            ),
            "public_pool worker should accept jobs addressed to its enrolled nodeId"
        )
    }

    func testMacComputeBackendClientDisablesSystemProxiesAndCancelsNonServerTrustChallengesWhenPinned() throws {
        let roots = try SystemTrust.rootCertificates()
        let pinnedConfig = MacComputeBackendClient.makeSessionConfiguration(
            requestTimeoutSeconds: 10,
            trustAnchors: roots
        )
        XCTAssertNotNil(
            pinnedConfig.connectionProxyDictionary,
            "Pinned public_pool MacComputeBackendClient must set connectionProxyDictionary = [:]"
        )
        XCTAssertTrue(
            pinnedConfig.connectionProxyDictionary?.isEmpty == true,
            "Pinned public_pool MacComputeBackendClient must disable host-configured system proxies"
        )

        let client = MacComputeBackendClient(
            baseURL: URL(string: "https://api.dittocloud.ai")!,
            apiToken: "test-token",
            trustAnchors: roots
        )
        let session = try XCTUnwrap(
            Mirror(reflecting: client).children.first { $0.label == "session" }?.value as? URLSession
        )
        XCTAssertNotNil(
            session.configuration.connectionProxyDictionary,
            "Pinned public_pool MacComputeBackendClient must set connectionProxyDictionary = [:]"
        )
        XCTAssertTrue(
            session.configuration.connectionProxyDictionary?.isEmpty == true,
            "Pinned public_pool MacComputeBackendClient must disable host-configured system proxies"
        )

        let delegate = try XCTUnwrap(session.delegate)
        let proxySpace = URLProtectionSpace(
            proxyHost: "127.0.0.1",
            port: 8888,
            type: NSURLProtectionSpaceHTTPProxy,
            realm: "host-proxy",
            authenticationMethod: NSURLAuthenticationMethodHTTPBasic
        )
        let challenge = URLAuthenticationChallenge(
            protectionSpace: proxySpace,
            proposedCredential: nil,
            previousFailureCount: 0,
            failureResponse: nil,
            error: nil,
            sender: DummyChallengeSender()
        )

        let sessionBox = DispositionBox()
        let sessionExp = expectation(description: "session auth challenge handled")
        delegate.urlSession?(session, didReceive: challenge) { disposition, _ in
            sessionBox.set(disposition)
            sessionExp.fulfill()
        }
        wait(for: [sessionExp], timeout: 2.0)
        XCTAssertEqual(
            sessionBox.get(),
            .cancelAuthenticationChallenge,
            "Pinned BackendConnectionPolicy must cancel non-serverTrust session challenges"
        )

        let taskDelegate = try XCTUnwrap(session.delegate as? URLSessionTaskDelegate)
        let dummyTask = session.dataTask(with: URL(string: "https://api.dittocloud.ai")!)
        defer { dummyTask.cancel() }
        let taskBox = DispositionBox()
        let taskExp = expectation(description: "task auth challenge handled")
        if let taskHandler = taskDelegate.urlSession(_:task:didReceive:completionHandler:) {
            taskHandler(session, dummyTask, challenge) { disposition, _ in
                taskBox.set(disposition)
                taskExp.fulfill()
            }
            wait(for: [taskExp], timeout: 2.0)
            XCTAssertEqual(
                taskBox.get(),
                .cancelAuthenticationChallenge,
                "Pinned BackendConnectionPolicy must cancel non-serverTrust task challenges"
            )
        } else {
            XCTFail("Pinned BackendConnectionPolicy must implement task-level auth challenge handling")
        }
    }

    func testWorkerRelaySessionRejectsMismatchedNodeIdAndExpiredAuthOnVMDataPlane() throws {
        let (caPath, certPath, keyPath) = try generateLoopbackCertBundle()
        let trustAnchors = try DittoEgressRelayClient.loadCertificates(fromPEMOrDERFileAt: caPath)
        let futureExp = Int64(Date().timeIntervalSince1970) + 300

        // 1. Mismatched nodeId must fail closed.
        let mismatchedRelay = try CustomAuthTLSRelay(
            certPath: certPath,
            keyPath: keyPath,
            authNodeId: "node-spoofed",
            expiresAt: futureExp
        )
        defer { mismatchedRelay.stop() }

        let mismatchedSession = WorkerRelaySession()
        mismatchedSession.update(WorkerRelaySession.Credentials(
            endpoint: "tls://127.0.0.1:\(mismatchedRelay.port)",
            sessionToken: "valid-token",
            expiresAt: Date().addingTimeInterval(300),
            trustAnchors: trustAnchors,
            timeoutSeconds: 5,
            expectedNodeId: "node-expected"
        ))
        XCTAssertThrowsError(
            try mismatchedSession.openTransport(),
            "WorkerRelaySession must reject relay auth_ok whose nodeId does not match expectedNodeId"
        )

        // 2. Already-expired expiresAt must fail closed even when nodeId matches.
        let expiredRelay = try CustomAuthTLSRelay(
            certPath: certPath,
            keyPath: keyPath,
            authNodeId: "node-expected",
            expiresAt: 1
        )
        defer { expiredRelay.stop() }

        let expiredSession = WorkerRelaySession()
        expiredSession.update(WorkerRelaySession.Credentials(
            endpoint: "tls://127.0.0.1:\(expiredRelay.port)",
            sessionToken: "valid-token",
            expiresAt: Date().addingTimeInterval(300),
            trustAnchors: trustAnchors,
            timeoutSeconds: 5,
            expectedNodeId: "node-expected"
        ))
        XCTAssertThrowsError(
            try expiredSession.openTransport(),
            "WorkerRelaySession must reject relay auth_ok with already-expired expiresAt"
        )

        // 3. Matching nodeId and future expiresAt succeeds.
        let validRelay = try CustomAuthTLSRelay(
            certPath: certPath,
            keyPath: keyPath,
            authNodeId: "node-expected",
            expiresAt: futureExp
        )
        defer { validRelay.stop() }

        let validSession = WorkerRelaySession()
        validSession.update(WorkerRelaySession.Credentials(
            endpoint: "tls://127.0.0.1:\(validRelay.port)",
            sessionToken: "valid-token",
            expiresAt: Date().addingTimeInterval(300),
            trustAnchors: trustAnchors,
            timeoutSeconds: 5,
            expectedNodeId: "node-expected"
        ))
        let transport = try validSession.openTransport()
        defer { transport.disconnect() }
        XCTAssertTrue(transport.isConnected)
    }

    func testRelayAndSystemTrustFailClosedOnEmptyPinnedAnchors() throws {
        let (caPath, certPath, _) = try generateLoopbackCertBundle()
        let caCerts = try DittoEgressRelayClient.loadCertificates(fromPEMOrDERFileAt: caPath)
        let serverCerts = try DittoEgressRelayClient.loadCertificates(fromPEMOrDERFileAt: certPath)

        var trustRef: SecTrust?
        XCTAssertEqual(
            SecTrustCreateWithCertificates(serverCerts as CFArray, SecPolicyCreateSSL(true, "127.0.0.1" as CFString), &trustRef),
            errSecSuccess
        )
        let trust = try XCTUnwrap(trustRef)
        XCTAssertTrue(
            DittoEgressRelayClient.evaluateServerTrust(trust, host: "127.0.0.1", pinnedAnchors: caCerts),
            "Matching pinned CA must succeed"
        )
        XCTAssertFalse(
            DittoEgressRelayClient.evaluateServerTrust(trust, host: "127.0.0.1", pinnedAnchors: []),
            "Empty pinnedAnchors must fail closed instead of falling back to host Keychain trust"
        )

        let systemRoots = try SystemTrust.rootCertificates()
        let sampleRoot = try XCTUnwrap(systemRoots.first)
        var rootTrustRef: SecTrust?
        XCTAssertEqual(
            SecTrustCreateWithCertificates([sampleRoot] as CFArray, SecPolicyCreateBasicX509(), &rootTrustRef),
            errSecSuccess
        )
        let rootTrust = try XCTUnwrap(rootTrustRef)
        XCTAssertFalse(
            DittoEgressRelayClient.evaluateServerTrust(rootTrust, host: "127.0.0.1", pinnedAnchors: []),
            "Empty pinnedAnchors must never accept system-trusted roots"
        )
        XCTAssertFalse(
            SystemTrust.evaluate(rootTrust, onlyTrusting: []),
            "SystemTrust.evaluate must fail closed when pinned anchors list is empty"
        )
    }

    func testMacComputeBackendClientRejectsOversizedResponse() async throws {
        let oversizedServer = try OversizedHTTPResponseServer(contentLength: MacComputeBackendClient.maxResponseBytes + 1024)
        defer { oversizedServer.stop() }

        let client = MacComputeBackendClient(
            baseURL: URL(string: "http://127.0.0.1:\(oversizedServer.port)")!,
            apiToken: "test-token",
            requestTimeoutSeconds: 5
        )
        do {
            _ = try await client.pollJob(nodeId: "node-1")
            XCTFail("Expected oversized backend response to be rejected")
        } catch let error as WorkerDaemonError {
            if case .decodingError(_, let detail) = error {
                XCTAssertTrue(detail.contains("maximum allowed size"), detail)
            } else {
                XCTFail("Unexpected WorkerDaemonError: \(error)")
            }
        }
    }

    // MARK: - Helpers

    private func generateLoopbackCertBundle() throws -> (caCert: String, serverCert: String, serverKey: String) {
        let dir = tempDir.appendingPathComponent("tls-\(UUID().uuidString)", isDirectory: true)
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

private final class DispositionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: URLSession.AuthChallengeDisposition?
    func set(_ v: URLSession.AuthChallengeDisposition) { lock.withLock { value = v } }
    func get() -> URLSession.AuthChallengeDisposition? { lock.withLock { value } }
}

private final class DummyChallengeSender: NSObject, URLAuthenticationChallengeSender {
    func use(_ credential: URLCredential, for challenge: URLAuthenticationChallenge) {}
    func continueWithoutCredential(for challenge: URLAuthenticationChallenge) {}
    func cancel(_ challenge: URLAuthenticationChallenge) {}
}

private final class CustomAuthTLSRelay {
    let port: UInt16
    private let process: Process

    init(certPath: String, keyPath: String, authNodeId: String, expiresAt: Int64) throws {
        let script = """
        import json, socket, ssl, struct, sys
        cert, key, auth_nid, exp = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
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
        hdr = read_exact(tls, 4)
        if hdr:
            length = struct.unpack("!I", hdr)[0]
            body = read_exact(tls, length)
            if body:
                write_frame(tls, json.dumps({"type": "auth_ok", "nodeId": auth_nid, "expiresAt": exp}).encode())
        try:
            tls.recv(1)
        except Exception:
            pass
        tls.close()
        sock.close()
        """
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = ["-u", "-c", script, certPath, keyPath, authNodeId, "\(expiresAt)"]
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

private final class OversizedHTTPResponseServer {
    let port: UInt16
    private let process: Process

    init(contentLength: Int) throws {
        let script = """
        import socket, sys
        cl = int(sys.argv[1])
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(2)
        print(sock.getsockname()[1], flush=True)
        conn, _ = sock.accept()
        try:
            conn.recv(4096)
            hdr = f"HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: {cl}\\r\\nConnection: close\\r\\n\\r\\n".encode()
            conn.sendall(hdr)
            conn.sendall(b"{" + b" " * 4096)
        except Exception:
            pass
        conn.close()
        sock.close()
        """
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = ["-u", "-c", script, "\(contentLength)"]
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
