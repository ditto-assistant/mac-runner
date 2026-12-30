import Darwin
import Foundation
import XCTest
@testable import MacRunner

/// Defensive regression tests for Darwin XNU `KERN_PROCARGS2` bearer-token scrubbing
/// and Seatbelt `sysctl-read` / `ipc-posix-shm-read-data` confinement boundaries.
final class ProcArgsAndSeatbeltBoundaryTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = URL(fileURLWithPath: "/private/tmp")
            .appendingPathComponent("mr-procargs-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    private func builtMacRunnerBinaryPath() -> String? {
        let bundleDir = Bundle.allBundles
            .first { $0.bundlePath.hasSuffix(".xctest") }?
            .bundleURL.deletingLastPathComponent()
        let candidates = [
            bundleDir?.appendingPathComponent("mac-runner").path,
            bundleDir?.deletingLastPathComponent().appendingPathComponent("mac-runner").path
        ].compactMap { $0 }
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    private func stageMacRunnerBinary(from sourcePath: String, in dir: URL) throws -> String {
        let dst = dir.appendingPathComponent("mac-runner")
        if FileManager.default.fileExists(atPath: dst.path) {
            try FileManager.default.removeItem(at: dst)
        }
        try FileManager.default.copyItem(atPath: sourcePath, toPath: dst.path)
        _ = Darwin.chmod(dst.path, 0o755)
        return dst.path
    }

    private func compileHelper(_ source: String, name: String, in dir: URL) throws -> String {
        let srcURL = dir.appendingPathComponent("\(name).c")
        let binURL = dir.appendingPathComponent(name)
        try source.write(to: srcURL, atomically: true, encoding: .utf8)
        let res = try ProcessExecutor.run("/usr/bin/clang", arguments: ["-O2", srcURL.path, "-o", binURL.path])
        XCTAssertTrue(res.succeeded, "clang failed: \(res.output)")
        return binURL.path
    }

    private func procArgsContains(pid: pid_t, needle: String) -> (readable: Bool, containsNeedle: Bool) {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard mib.withUnsafeMutableBufferPointer({
            Darwin.sysctl($0.baseAddress, u_int($0.count), nil, &size, nil, 0)
        }) == 0, size > 0 else {
            return (false, false)
        }
        var buf = [UInt8](repeating: 0, count: size)
        let rc = mib.withUnsafeMutableBufferPointer { mibBuf in
            buf.withUnsafeMutableBytes { rawBuf in
                Darwin.sysctl(mibBuf.baseAddress, u_int(mibBuf.count), rawBuf.baseAddress, &size, nil, 0)
            }
        }
        guard rc == 0 else {
            return (false, false)
        }
        let needleBytes = Array(needle.utf8)
        guard !needleBytes.isEmpty, size >= needleBytes.count else {
            return (true, false)
        }
        let slice = buf.prefix(size)
        for i in 0...(slice.count - needleBytes.count) {
            var matched = true
            for j in 0..<needleBytes.count {
                if slice[i + j] != needleBytes[j] {
                    matched = false
                    break
                }
            }
            if matched {
                return (true, true)
            }
        }
        return (true, false)
    }

    private func waitForReadyLine(from handle: FileHandle, timeout: TimeInterval = 8) -> String {
        var collected = Data()
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            var pfd = pollfd(fd: handle.fileDescriptor, events: Int16(POLLIN), revents: 0)
            if poll(&pfd, 1, 100) > 0 {
                let chunk = handle.availableData
                if chunk.isEmpty { break }
                collected.append(chunk)
                let text = String(decoding: collected, as: UTF8.self)
                if let line = text.split(separator: "\n").first(where: { $0.contains("\"ready\"") }) {
                    return String(line)
                }
            }
        }
        return String(decoding: collected, as: UTF8.self)
    }

    /// Minimal loopback-only HTTP stub for live `mac-runner worker` end-to-end tests.
    private final class LoopbackWorkerStub: @unchecked Sendable {
        let port: UInt16
        private let listenFD: Int32
        private let lock = NSLock()
        private let execArgv: [String]
        private var stopped = false
        private var dispatchedJob = false
        private var completedPayloadData: Data?
        private let completionSemaphore = DispatchSemaphore(value: 0)

        init(execArgv: [String]) throws {
            self.execArgv = execArgv
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            var yes: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

            let bindRC = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bindRC == 0, Darwin.listen(fd, 16) == 0 else {
                let err = errno
                Darwin.close(fd)
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
            }

            var bound = sockaddr_in()
            var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &bound) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.getsockname(fd, $0, &boundLen)
                }
            }
            self.listenFD = fd
            self.port = UInt16(bigEndian: bound.sin_port)

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.serveLoop()
            }
        }

        func waitForCompletion(timeout: TimeInterval) -> Data? {
            _ = completionSemaphore.wait(timeout: .now() + timeout)
            lock.lock()
            defer { lock.unlock() }
            return completedPayloadData
        }

        func stop() {
            lock.lock()
            stopped = true
            lock.unlock()
            Darwin.close(listenFD)
        }

        private func isStopped() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return stopped
        }

        private func serveLoop() {
            while !isStopped() {
                var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
                if poll(&pfd, 1, 100) <= 0 { continue }
                let clientFD = Darwin.accept(listenFD, nil, nil)
                if clientFD < 0 { continue }
                handleClient(clientFD)
                Darwin.close(clientFD)
            }
        }

        private func handleClient(_ fd: Int32) {
            var tv = timeval(tv_sec: 2, tv_usec: 0)
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            var raw = Data()
            var buf = [UInt8](repeating: 0, count: 8192)
            var headerEnd: Range<Data.Index>?
            var expectedBodyLen = 0

            while true {
                let n = Darwin.recv(fd, &buf, buf.count, 0)
                if n <= 0 { break }
                raw.append(contentsOf: buf[0..<n])
                if headerEnd == nil, let found = raw.range(of: Data("\r\n\r\n".utf8)) {
                    headerEnd = found
                    let headerStr = String(decoding: raw[..<found.lowerBound], as: UTF8.self)
                    for line in headerStr.split(separator: "\r\n") {
                        let lower = line.lowercased()
                        if lower.hasPrefix("content-length:") {
                            let val = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                            expectedBodyLen = Int(val) ?? 0
                        }
                    }
                }
                if let end = headerEnd, raw.count - end.upperBound >= expectedBodyLen {
                    break
                }
            }

            guard let end = headerEnd else { return }
            let headerStr = String(decoding: raw[..<end.lowerBound], as: UTF8.self)
            let firstLine = headerStr.split(separator: "\r\n").first.map(String.init) ?? ""
            let parts = firstLine.split(separator: " ")
            let path = parts.count >= 2 ? String(parts[1]) : ""
            let bodyData = raw[end.upperBound..<min(raw.count, end.upperBound + expectedBodyLen)]

            let responseBody: String
            if path.hasSuffix("/challenge") {
                responseBody = #"{"challenge":"audit-challenge-1","expiresAt":"2099-01-01T00:00:00Z"}"#
            } else if path.hasSuffix("/enroll") {
                responseBody = #"{"node":{"id":"node-1","status":"active","accessPolicy":"owner_only","egressPolicy":"none","ownerUserId":"owner-1"}}"#
            } else if path.hasSuffix("/jobs/poll") {
                lock.lock()
                let shouldDispatch = !dispatchedJob
                if shouldDispatch { dispatchedJob = true }
                lock.unlock()
                if shouldDispatch {
                    let argvJSON = (try? JSONEncoder().encode(execArgv)).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
                    responseBody = """
                    {"job":{"id":"job-1","leaseId":"lease-a","nodeId":"node-1","kind":"exec","requester":{"userId":"owner-1","scope":"personal"},"payload":{"argv":\(argvJSON),"timeoutSeconds":10}}}
                    """
                } else {
                    responseBody = #"{"job":null}"#
                }
            } else if path.hasSuffix("/complete") {
                lock.lock()
                if completedPayloadData == nil {
                    completedPayloadData = Data(bodyData)
                    completionSemaphore.signal()
                }
                lock.unlock()
                responseBody = #"{}"#
            } else {
                responseBody = #"{}"#
            }

            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(responseBody.utf8.count)\r\nConnection: close\r\n\r\n\(responseBody)"
            let respBytes = Array(resp.utf8)
            _ = respBytes.withUnsafeBytes { ptr in
                Darwin.send(fd, ptr.baseAddress, ptr.count, 0)
            }
        }
    }

    func testLiveWorkerExecJobCannotRecoverDittoAPITokenFromParentViaKernelProcArgs2() throws {
        guard let binary = builtMacRunnerBinaryPath() else {
            throw XCTSkip("Built mac-runner executable not found next to test bundle")
        }

        let canaryToken = "ditto_test_canary_worker_token_0123456789ABCDEF"
        let leaseRoot = tempDir.appendingPathComponent("worker-leases", isDirectory: true)
        let workDir = leaseRoot
            .appendingPathComponent("lease-a", isDirectory: true)
            .appendingPathComponent("work", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)

        let probeC = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <sys/sysctl.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
            if (argc < 2) return 2;
            const char *needle = argv[1];
            pid_t ppid = getppid();
            int mib[3] = { CTL_KERN, KERN_PROCARGS2, ppid };
            size_t sz = 0;
            if (sysctl(mib, 3, NULL, &sz, NULL, 0) != 0 || sz == 0) {
                printf("PROCARGS_DENIED\\n");
                return 0;
            }
            char *buf = calloc(1, sz + 1);
            if (!buf) return 3;
            if (sysctl(mib, 3, buf, &sz, NULL, 0) != 0) {
                printf("PROCARGS_DENIED\\n");
                free(buf);
                return 0;
            }
            for (size_t i = 0; i < sz; i++) { if (buf[i] == 0) buf[i] = ' '; }
            if (strstr(buf, needle) != NULL) {
                printf("LEAKED_TOKEN_FOUND\\n");
            } else {
                printf("TOKEN_SCRUBBED\\n");
            }
            free(buf);
            return 0;
        }
        """
        _ = try compileHelper(probeC, name: "probe_ppid", in: workDir)

        let stub = try LoopbackWorkerStub(execArgv: ["/work/probe_ppid", canaryToken])
        defer { stub.stop() }

        let worker = Process()
        worker.executableURL = URL(fileURLWithPath: binary)
        worker.arguments = [
            "worker",
            "--backend-url", "http://127.0.0.1:\(stub.port)",
            "--driver", "sandboxed-workspace",
            "--access-policy", "owner_only",
            "--egress-policy", "none",
            "--accept-compute-risks",
            "--allow-dev-attestation",
            "--poll-interval-ms", "50",
            "--lease-root", leaseRoot.path
        ]
        var env = ProcessInfo.processInfo.environment
        env["DITTO_API_TOKEN"] = canaryToken
        worker.environment = env
        let errPipe = Pipe()
        worker.standardOutput = FileHandle.nullDevice
        worker.standardError = errPipe
        try worker.run()
        defer {
            if worker.isRunning {
                worker.terminate()
                let deadline = Date().addingTimeInterval(3)
                while worker.isRunning && Date() < deadline { usleep(50_000) }
                if worker.isRunning { _ = kill(worker.processIdentifier, SIGKILL) }
                worker.waitUntilExit()
            }
        }

        guard let completedData = stub.waitForCompletion(timeout: 15) else {
            let errText = String(decoding: errPipe.fileHandleForReading.availableData, as: UTF8.self)
            XCTFail("Live mac-runner worker did not complete exec job within timeout. stderr=\(errText)")
            return
        }

        let completed = try JSONDecoder().decode(MacComputeCompleteJobRequest.self, from: completedData)
        XCTAssertEqual(completed.status, "completed", "exec job failed: \(completed.error ?? "nil")")
        let out: String
        if case .object(let obj) = completed.result, case .string(let s) = obj["stdout"] {
            out = s
        } else {
            out = ""
        }
        XCTAssertFalse(
            out.contains("LEAKED_TOKEN_FOUND"),
            "Sandboxed exec child recovered DITTO_API_TOKEN from live mac-runner worker via KERN_PROCARGS2(getppid()): \(out)"
        )
        XCTAssertTrue(
            out.contains("TOKEN_SCRUBBED") || out.contains("PROCARGS_DENIED"),
            "Expected explicit TOKEN_SCRUBBED or PROCARGS_DENIED confirmation from probe_ppid, got: \(out)"
        )
    }

    func testLiveSidecarTokenCannotBeDiscoveredOrRecoveredFromSandboxedExec() async throws {
        guard let binary = builtMacRunnerBinaryPath() else {
            throw XCTSkip("Built mac-runner executable not found next to test bundle")
        }

        let canaryToken = "ditto_test_canary_sidecar_token_0123456789ABCDEF"
        let sidecar = Process()
        sidecar.executableURL = URL(fileURLWithPath: binary)
        sidecar.arguments = ["sidecar", "--port", "0"]
        var env = ProcessInfo.processInfo.environment
        env["SIDECAR_TOKEN"] = canaryToken
        sidecar.environment = env
        let outPipe = Pipe()
        sidecar.standardOutput = outPipe
        sidecar.standardError = FileHandle.nullDevice
        try sidecar.run()
        defer {
            if sidecar.isRunning { sidecar.terminate(); sidecar.waitUntilExit() }
        }

        let readyText = waitForReadyLine(from: outPipe.fileHandleForReading)
        XCTAssertTrue(readyText.contains("\"ready\""), "Sidecar did not become ready: \(readyText)")

        let executor = try SandboxedWorkspaceExecutor(
            leaseRoot: tempDir.appendingPathComponent("leases", isDirectory: true).path,
            maxSlots: 2,
            enforceSeatbeltOnExec: true
        )
        let startOutcome = await executor.execute(job: MacComputeJobView(
            id: UUID().uuidString, leaseId: "lease-a", nodeId: "node-1", kind: "start_vm", payload: .object([:])
        ))
        XCTAssertEqual(startOutcome.status, "completed")
        let workDir = URL(fileURLWithPath: try await executor.leaseWorkDirectory(for: "lease-a"))

        let probeC = """
        #include <errno.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <sys/sysctl.h>
        #include <unistd.h>

        static int procargs_contains(pid_t pid, const char *needle, int *readable) {
            int mib[3] = { CTL_KERN, KERN_PROCARGS2, pid };
            size_t sz = 0;
            if (sysctl(mib, 3, NULL, &sz, NULL, 0) != 0 || sz == 0) {
                *readable = 0;
                return 0;
            }
            char *buf = calloc(1, sz + 1);
            if (!buf) { *readable = 0; return 0; }
            if (sysctl(mib, 3, buf, &sz, NULL, 0) != 0) {
                free(buf);
                *readable = 0;
                return 0;
            }
            *readable = 1;
            for (size_t i = 0; i < sz; i++) { if (buf[i] == 0) buf[i] = ' '; }
            int hit = strstr(buf, needle) != NULL;
            free(buf);
            return hit;
        }

        int main(int argc, char **argv) {
            if (argc < 3) return 2;
            const char *needle = argv[1];
            pid_t targetPid = (pid_t)atoi(argv[2]);
            pid_t selfPid = getpid();

            int mibUid[4] = { CTL_KERN, KERN_PROC, KERN_PROC_UID, (int)getuid() };
            size_t szUid = 0;
            int rUid = sysctl(mibUid, 4, NULL, &szUid, NULL, 0);
            int eUid = errno;
            int scanHit = 0;
            if (rUid == 0 && szUid > 0) {
                struct kinfo_proc *procs = malloc(szUid);
                if (procs && sysctl(mibUid, 4, procs, &szUid, NULL, 0) == 0) {
                    size_t count = szUid / sizeof(struct kinfo_proc);
                    for (size_t i = 0; i < count; i++) {
                        pid_t p = procs[i].kp_proc.p_pid;
                        if (p <= 1 || p == selfPid) continue;
                        int rd = 0;
                        if (procargs_contains(p, needle, &rd)) {
                            scanHit = 1;
                            break;
                        }
                    }
                }
                free(procs);
            }

            int directReadable = 0;
            int directHit = procargs_contains(targetPid, needle, &directReadable);
            const char *directStatus = !directReadable ? "PROCARGS_DENIED"
                : (directHit ? "LEAKED_TOKEN_FOUND" : "TOKEN_SCRUBBED");

            printf("scan_uid=%d(%d) scan_hit=%d direct=%s\\n", rUid, eUid, scanHit, directStatus);
            return 0;
        }
        """
        let probePath = try compileHelper(probeC, name: "probe_sidecar", in: workDir)
        let outcome = await executor.execute(job: MacComputeJobView(
            id: UUID().uuidString,
            leaseId: "lease-a",
            nodeId: "node-1",
            kind: "exec",
            payload: .object([
                "argv": .array([.string(probePath), .string(canaryToken), .string("\(sidecar.processIdentifier)")]),
                "timeoutSeconds": .int(10)
            ])
        ))
        XCTAssertEqual(outcome.status, "completed", outcome.error ?? "")
        let out: String
        if case .object(let obj) = outcome.result, case .string(let s) = obj["stdout"] { out = s } else { out = "" }
        XCTAssertTrue(out.contains("scan_uid=-1(1)"), "Per-lease Seatbelt must block KERN_PROC_UID process discovery: \(out)")
        XCTAssertTrue(out.contains("scan_hit=0"), "Sandboxed exec discovered SIDECAR_TOKEN without PID hint via KERN_PROC_UID + KERN_PROCARGS2: \(out)")
        XCTAssertFalse(out.contains("direct=LEAKED_TOKEN_FOUND"), "Sandboxed exec recovered SIDECAR_TOKEN from live mac-runner sidecar via KERN_PROCARGS2: \(out)")
        XCTAssertTrue(out.contains("direct=TOKEN_SCRUBBED") || out.contains("direct=PROCARGS_DENIED"), "Expected explicit direct=TOKEN_SCRUBBED or direct=PROCARGS_DENIED confirmation, got: \(out)")
    }

    func testSeatbeltProfilesBlockProcessEnumerationAndForeignPosixShmWhilePreservingSafeSysctlsAndWatchdog() async throws {
        let executor = try SandboxedWorkspaceExecutor(
            leaseRoot: tempDir.appendingPathComponent("leases-shm", isDirectory: true).path,
            maxSlots: 2,
            enforceSeatbeltOnExec: true
        )
        _ = await executor.execute(job: MacComputeJobView(
            id: UUID().uuidString, leaseId: "lease-a", nodeId: "node-1", kind: "start_vm", payload: .object([:])
        ))
        let workDir = URL(fileURLWithPath: try await executor.leaseWorkDirectory(for: "lease-a"))

        let shmName = "/mrt-\(UUID().uuidString.prefix(8))"
        let probeC = """
        #include <errno.h>
        #include <fcntl.h>
        #include <stdio.h>
        #include <string.h>
        #include <sys/mman.h>
        #include <sys/stat.h>
        #include <sys/sysctl.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
            if (argc >= 3 && strcmp(argv[1], "--create") == 0) {
                int fd = shm_open(argv[2], O_CREAT | O_RDWR, 0600);
                if (fd < 0) return 1;
                const char *msg = "EXTERNAL_SHM_SECRET";
                size_t len = strlen(msg);
                if (ftruncate(fd, (off_t)len) != 0) { close(fd); return 2; }
                void *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (m == MAP_FAILED) { close(fd); return 3; }
                memcpy(m, msg, len);
                munmap(m, len);
                close(fd);
                return 0;
            }

            int mibAll[3] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL };
            size_t szAll = 0;
            int rAll = sysctl(mibAll, 3, NULL, &szAll, NULL, 0);
            int eAll = errno;

            int mibUid[4] = { CTL_KERN, KERN_PROC, KERN_PROC_UID, (int)getuid() };
            size_t szUid = 0;
            int rUid = sysctl(mibUid, 4, NULL, &szUid, NULL, 0);
            int eUid = errno;

            char hwModel[128] = {0};
            size_t hwSz = sizeof(hwModel);
            errno = 0;
            int rHw = sysctlbyname("hw.model", hwModel, &hwSz, NULL, 0);
            int eHw = (rHw == 0) ? 0 : errno;

            int mibSelf[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)getpid() };
            struct kinfo_proc kp;
            size_t kpSz = sizeof(kp);
            errno = 0;
            int rSelf = sysctl(mibSelf, 4, &kp, &kpSz, NULL, 0);
            int eSelf = (rSelf == 0) ? 0 : errno;

            int mibParent[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)getppid() };
            struct kinfo_proc pkp;
            size_t pkpSz = sizeof(pkp);
            errno = 0;
            int rParent = sysctl(mibParent, 4, &pkp, &pkpSz, NULL, 0);
            int eParent = (rParent == 0) ? 0 : errno;
            long parentStartSec = (rParent == 0 && pkpSz >= sizeof(pkp)) ? (long)pkp.kp_proc.p_starttime.tv_sec : 0;

            errno = 0;
            int fd = shm_open(argv[1], O_RDONLY, 0);
            int eShm = (fd >= 0) ? 0 : errno;
            char shmData[64] = "DENIED";
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) == 0 && st.st_size > 0) {
                    size_t mapLen = (size_t)st.st_size;
                    if (mapLen >= sizeof(shmData)) mapLen = sizeof(shmData) - 1;
                    void *m = mmap(NULL, mapLen, PROT_READ, MAP_SHARED, fd, 0);
                    if (m != MAP_FAILED) {
                        memcpy(shmData, m, mapLen);
                        shmData[mapLen] = '\\0';
                        munmap(m, mapLen);
                    }
                }
                close(fd);
            }

            printf("all=%d(%d) uid=%d(%d) shm=%d(%d) shm_data=%s hw=%d(%d) selfpid=%d(%d) parentpid=%d(%d) parentstart=%ld\\n",
                   rAll, eAll, rUid, eUid, fd >= 0 ? 0 : -1, eShm, shmData, rHw, eHw, rSelf, eSelf, rParent, eParent, parentStartSec);
            return 0;
        }
        """
        let probePath = try compileHelper(probeC, name: "probe_sys_shm", in: workDir)
        let created = try ProcessExecutor.run(probePath, arguments: ["--create", shmName])
        XCTAssertTrue(created.succeeded, "Failed creating test shm: \(created.output)")
        defer { _ = shm_unlink(shmName) }

        let outcome = await executor.execute(job: MacComputeJobView(
            id: UUID().uuidString,
            leaseId: "lease-a",
            nodeId: "node-1",
            kind: "exec",
            payload: .object([
                "argv": .array([.string(probePath), .string(shmName)]),
                "timeoutSeconds": .int(10)
            ])
        ))
        XCTAssertEqual(outcome.status, "completed", outcome.error ?? "")
        let out: String
        if case .object(let obj) = outcome.result, case .string(let s) = obj["stdout"] { out = s } else { out = "" }
        XCTAssertTrue(out.contains("all=-1(1)"), "Per-lease Seatbelt must block KERN_PROC_ALL: \(out)")
        XCTAssertTrue(out.contains("uid=-1(1)"), "Per-lease Seatbelt must block KERN_PROC_UID: \(out)")
        XCTAssertTrue(out.contains("shm=-1(1)"), "Per-lease Seatbelt must block foreign POSIX shm: \(out)")
        XCTAssertFalse(out.contains("EXTERNAL_SHM_SECRET"), "Per-lease Seatbelt leaked host POSIX shm contents: \(out)")
        XCTAssertTrue(out.contains("hw=0(0)"), "Per-lease Seatbelt must preserve hw.model sysctl: \(out)")
        XCTAssertTrue(out.contains("selfpid=0(0)"), "Per-lease Seatbelt must preserve self KERN_PROC_PID: \(out)")

        let wsRoot = tempDir.appendingPathComponent("ws-root", isDirectory: true)
        try FileManager.default.createDirectory(at: wsRoot, withIntermediateDirectories: true)
        let wsProbe = try compileHelper(probeC, name: "probe_ws_sys", in: wsRoot)
        let wsProfile = try WorkerSandbox.generateSeatbeltProfile(
            config: WorkerSandboxConfig(leaseDataRoot: wsRoot.path, workerBinaryPath: wsProbe)
        )
        let wsRes = try WorkerSandbox.runSandboxed(
            profileContent: wsProfile,
            executablePath: wsProbe,
            arguments: [shmName]
        )
        XCTAssertEqual(wsRes.exitCode, 0, wsRes.output)
        XCTAssertTrue(wsRes.output.contains("all=-1(1)"), "WorkerSandbox must block KERN_PROC_ALL: \(wsRes.output)")
        XCTAssertTrue(wsRes.output.contains("uid=-1(1)"), "WorkerSandbox must block KERN_PROC_UID: \(wsRes.output)")
        XCTAssertTrue(wsRes.output.contains("hw=0(0)"), "WorkerSandbox must preserve hw.model sysctl: \(wsRes.output)")
        XCTAssertTrue(wsRes.output.contains("selfpid=0(0)"), "WorkerSandbox must preserve self KERN_PROC_PID: \(wsRes.output)")
        XCTAssertTrue(wsRes.output.contains("parentpid=0(0)"), "WorkerSandbox must preserve parent KERN_PROC_PID for SidecarWatchdog: \(wsRes.output)")
        XCTAssertFalse(wsRes.output.contains("parentstart=0"), "WorkerSandbox must return parent p_starttime for PID-reuse detection: \(wsRes.output)")

        if let binary = builtMacRunnerBinaryPath() {
            let stagedBinary = try stageMacRunnerBinary(from: binary, in: wsRoot)
            let watchedParent = Process()
            watchedParent.executableURL = URL(fileURLWithPath: "/bin/sleep")
            watchedParent.arguments = ["30"]
            try watchedParent.run()
            defer {
                if watchedParent.isRunning { watchedParent.terminate(); watchedParent.waitUntilExit() }
            }

            let sandboxToken = "ditto_test_canary_sandbox_sidecar_token_9876543210"
            let sidecar = Process()
            sidecar.executableURL = URL(fileURLWithPath: stagedBinary)
            sidecar.arguments = ["sidecar", "--sandbox", "--port", "0", "--lease-root", wsRoot.path]
            var env = ProcessInfo.processInfo.environment
            env["SIDECAR_TOKEN"] = sandboxToken
            env["SIDECAR_PARENT_PID"] = "\(watchedParent.processIdentifier)"
            sidecar.environment = env
            let outPipe = Pipe()
            let errPipe = Pipe()
            sidecar.standardOutput = outPipe
            sidecar.standardError = errPipe
            try sidecar.run()
            defer {
                if sidecar.isRunning { sidecar.terminate(); sidecar.waitUntilExit() }
            }

            let readyLine = waitForReadyLine(from: outPipe.fileHandleForReading)
            XCTAssertTrue(readyLine.contains("\"ready\""), "Sandboxed sidecar did not become ready: \(readyLine)")
            let readyPayload = try JSONDecoder().decode(SidecarReadyPayload.self, from: Data(readyLine.utf8))

            let parentProbe = procArgsContains(pid: sidecar.processIdentifier, needle: sandboxToken)
            let childProbe = procArgsContains(pid: readyPayload.pid, needle: sandboxToken)
            XCTAssertFalse(parentProbe.containsNeedle, "Outer `sidecar --sandbox` launcher leaked SIDECAR_TOKEN in KERN_PROCARGS2")
            XCTAssertFalse(childProbe.containsNeedle, "Inner sandboxed `sidecar` child leaked SIDECAR_TOKEN in KERN_PROCARGS2")

            usleep(800_000)
            XCTAssertTrue(sidecar.isRunning, "Sandboxed sidecar exited prematurely while SIDECAR_PARENT_PID was alive")

            watchedParent.terminate()
            watchedParent.waitUntilExit()
            let exitDeadline = Date().addingTimeInterval(5)
            while sidecar.isRunning && Date() < exitDeadline {
                usleep(100_000)
            }
            XCTAssertFalse(sidecar.isRunning, "Sandboxed sidecar failed to shut down after SIDECAR_PARENT_PID exited")
        }
    }
}
