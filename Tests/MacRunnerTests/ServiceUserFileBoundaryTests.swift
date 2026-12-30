import Foundation
import XCTest
@testable import MacRunner

/// CI jobs own everything in a dedicated user's home. Nothing they plant there may redirect a file
/// operation of the host user or root.
final class ServiceUserFileBoundaryTests: XCTestCase {
    private let username = "_macrunner"
    private var tempDir: URL!
    private var usersRoot: URL!
    private var victim: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mac-runner-boundary-\(UUID().uuidString)", isDirectory: true)
        usersRoot = tempDir.appendingPathComponent("Users", isDirectory: true)
        victim = tempDir.appendingPathComponent("host-documents", isDirectory: true)
        try FileManager.default.createDirectory(at: victim, withIntermediateDirectories: true)
        try "precious".write(to: victim.appendingPathComponent("secret.txt"), atomically: true, encoding: .utf8)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    // MARK: - Disk cleanup

    func testCleanupDoesNotFollowAPlantedWorkspaceLink() throws {
        let runner = Runner(name: "isolated", repo: "owner/repo", status: .stopped)
        let workspace = try makeWorkspace(runner.id)
        try FileManager.default.createSymbolicLink(
            at: workspace.appendingPathComponent("_work"), withDestinationURL: victim
        )

        let report = try cleanup(runner, dryRun: false)
        XCTAssertTrue(FileManager.default.fileExists(atPath: victim.appendingPathComponent("secret.txt").path))
        XCTAssertEqual(report.removedPaths, [])
        XCTAssertEqual(report.reclaimedBytes, 0)
    }

    func testCleanupEmptiesADedicatedWorkspaceAsTheServiceUserOnly() throws {
        let runner = Runner(name: "isolated", repo: "owner/it's", status: .stopped)
        let work = try makeWorkspace(runner.id).appendingPathComponent("_work", isDirectory: true)
        try FileManager.default.createDirectory(at: work.appendingPathComponent("repo"), withIntermediateDirectories: true)
        try Data(repeating: 1, count: 64 * 1024).write(to: work.appendingPathComponent("repo/blob"))
        // Emptying the workspace must remove this link, not what it points to.
        try FileManager.default.createSymbolicLink(at: work.appendingPathComponent(".link"), withDestinationURL: victim)

        let preview = try cleanup(runner, dryRun: true)
        XCTAssertEqual(preview.removedPaths, [work.path + "/.link", work.path + "/repo"])
        XCTAssertGreaterThanOrEqual(preview.reclaimedBytes, 64 * 1024)
        XCTAssertTrue(FileManager.default.fileExists(atPath: work.appendingPathComponent("repo/blob").path))

        XCTAssertEqual(try cleanup(runner, dryRun: false), DiskCleanupReport(
            reclaimedBytes: preview.reclaimedBytes, removedPaths: preview.removedPaths, skippedRunnerNames: [], dryRun: false
        ))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: work.path), [])
        XCTAssertTrue(FileManager.default.fileExists(atPath: victim.appendingPathComponent("secret.txt").path))

        // Without service-user rights nothing may be touched, whoever owns it.
        try "again".write(to: work.appendingPathComponent("file"), atomically: true, encoding: .utf8)
        let denied = try DiskCleanupService(homeDirectory: tempDir, usersRoot: usersRoot, runAsServiceUser: { _, _ in nil })
            .cleanup(runners: [runner], globalIsolationMode: isolation, includeSharedCaches: false, dryRun: false)
        XCTAssertEqual(denied.removedPaths, [])
        XCTAssertTrue(FileManager.default.fileExists(atPath: work.appendingPathComponent("file").path))
    }

    func testCleanupOutputIsOnlyReported() {
        let runner = URL(fileURLWithPath: "/Users/_macrunner/.mac-runner/runners/x")
        let parsed = DiskCleanupService.parseWorkspaceCleanup(
            "profile noise\nmac-runner-cleanup 4\n./a\u{1B}[2J\n/etc/passwd\n", runnerDirectory: runner
        )
        XCTAssertEqual(parsed.bytes, 4096)
        XCTAssertEqual(parsed.paths, [runner.path + "/_work/a[2J"])
        XCTAssertEqual(DiskCleanupService.parseWorkspaceCleanup("mac-runner-cleanup 99999999999999999\n./a", runnerDirectory: runner).bytes, 0)
    }

    // MARK: - Uninstall

    func testUninstallIgnoresRedirectedServiceUserStorage() throws {
        let id = UUID()
        let hostRunners = tempDir.appendingPathComponent("host/.mac-runner/runners", isDirectory: true)
        try FileManager.default.createDirectory(
            at: hostRunners.appendingPathComponent(id.uuidString), withIntermediateDirectories: true
        )
        let storage = usersRoot.appendingPathComponent("\(username)/.mac-runner", isDirectory: true)
        try FileManager.default.createDirectory(at: storage, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: storage.appendingPathComponent("runners"), withDestinationURL: hostRunners)

        let service = UninstallService(homeDirectory: tempDir.appendingPathComponent("home"), usersRoot: usersRoot)
        XCTAssertEqual(service.orphanedWorkspaces(runners: [], globalIsolationMode: isolation).map(\.path), [])
        let runner = Runner(id: id, name: "isolated", repo: "owner/repo", status: .stopped)
        let plan = service.plan(runners: [runner], globalIsolationMode: isolation, includeApplication: false)
        XCTAssertEqual(plan.items.map(\.path), [])
    }

    func testWorkspaceRemovalAlwaysRunsAsTheHomeOwner() throws {
        let path = "/Users/_macrunner/.mac-runner/runners/\(UUID().uuidString)"
        XCTAssertEqual(try RunnerDirectory.removalArguments(for: path), [
            "-n", "-H", "-u", "_macrunner", "/bin/bash", "-l", "-c", "/bin/rm -rf '\(path)'"
        ])
        for refused in [
            "/Users/\(NSUserName())/.mac-runner/runners/x", "/Users/root/.mac-runner/runners/x", "/Users/_macrunner/.mac-runner",
            "/Users/_macrunner/other/.mac-runner/x", "/private/etc/.mac-runner/runners/x"
        ] {
            XCTAssertThrowsError(try RunnerDirectory.removalArguments(for: refused), refused)
        }
    }

    // MARK: - Logs

    func testRunnerEventsAreNotAppendedToAHardLinkedFile() throws {
        let file = victim.appendingPathComponent("secret.txt")
        let log = tempDir.appendingPathComponent("runner.log")
        try FileManager.default.linkItem(at: file, to: log)
        XCTAssertThrowsError(try RunnerLogs.openForAppending(log.path))
        XCTAssertNil(RunnerLogs.openForReading(log.path))
        XCTAssertEqual(try String(contentsOf: file, encoding: .utf8), "precious")
        XCTAssertNoThrow(try RunnerLogs.openForAppending(tempDir.appendingPathComponent("ordinary.log").path).close())
    }

    func testServiceUserLogsAreNotOpenedThroughALinkedFolder() throws {
        // The temporary folder itself is behind a link (/var), so use its real path.
        let root = URL(fileURLWithPath: try XCTUnwrap(realpath(tempDir.path, nil).map { String(cString: $0) }))
        let linked = root.appendingPathComponent("linked")
        try FileManager.default.createSymbolicLink(at: linked, withDestinationURL: victim)
        XCTAssertThrowsError(
            try RunnerLogs.openForAppending(linked.appendingPathComponent("runner.log").path, inOtherHome: true)
        )
        XCTAssertNil(RunnerLogs.openForReading(linked.appendingPathComponent("secret.txt").path, inOtherHome: true))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: victim.path), ["secret.txt"])

        let log = root.appendingPathComponent("runner.log")
        for line in ["one\n", "two\n"] {
            let handle = try RunnerLogs.openForAppending(log.path, inOtherHome: true)
            XCTAssertEqual(fcntl(handle.fileDescriptor, F_GETFL) & O_NONBLOCK, 0)
            handle.write(Data(line.utf8))
            try handle.close()
        }
        XCTAssertEqual(RunnerLogs.lastLines(of: log.path, count: 5), ["one", "two"])

        let runner = ".mac-runner/runners/x/runner.log"
        XCTAssertTrue(RunnerLogs.isInOtherHome("/Users/_macrunner/\(runner)", home: "/Users/alice"))
        XCTAssertTrue(RunnerLogs.isInOtherHome("/USERS/_macrunner/\(runner)", home: "/Users/alice"))
        XCTAssertTrue(RunnerLogs.isInOtherHome("/Users/alice2/\(runner)", home: "/Users/alice"))
        XCTAssertFalse(RunnerLogs.isInOtherHome("/Users/alice/\(runner)", home: "/Users/alice"))
        XCTAssertFalse(RunnerLogs.isInOtherHome("/users/alice/\(runner)", home: "/Users/Alice"))
        XCTAssertFalse(RunnerLogs.isInOtherHome("/Volumes/Data/alice/\(runner)", home: "/Volumes/Data/alice"))
    }

    func testPlantedLogsAreNeitherFollowedNorWaitedFor() throws {
        let link = tempDir.appendingPathComponent("link.log").path
        try "precious\n".write(to: victim.appendingPathComponent("secret.txt"), atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: victim.appendingPathComponent("secret.txt").path)
        XCTAssertEqual(RunnerLogs.tail(of: link, count: 10).lines, [])
        XCTAssertEqual(LogFollower(path: link, offset: 0).readNewLines(), [])

        // Opening a pipe nobody writes to used to block the app's main thread for good.
        let pipe = tempDir.appendingPathComponent("pipe.log").path
        XCTAssertEqual(mkfifo(pipe, 0o600), 0)
        let done = expectation(description: "a pipe is refused at once")
        DispatchQueue.global().async {
            XCTAssertNil(JobLogTracker(path: pipe).currentJob)
            XCTAssertNil(try? RunnerLogs.openForAppending(pipe))
            done.fulfill()
        }
        wait(for: [done], timeout: 5)
    }

    func testHardLinkUnlinkRaceCannotBypassOwnerCheckOnAppendOrRead() throws {
        let root = URL(fileURLWithPath: try XCTUnwrap(realpath(tempDir.path, nil).map { String(cString: $0) }))
        let hostFile = root.appendingPathComponent("host-zshrc")
        try "export SAFE=1\n".write(to: hostFile, atomically: true, encoding: .utf8)

        let otherUID = getuid() &+ 1

        // 1. Even if the planted hard link is unlinked between open() and fstat() so st_nlink drops
        // back to 1, requiring st_uid == expectedOwnerUID rejects both openForAppending and openForReading.
        let appendLink = root.appendingPathComponent("runner-append.log")
        try FileManager.default.linkItem(at: hostFile, to: appendLink)
        XCTAssertThrowsError(
            try RunnerLogs.openForAppending(
                appendLink.path,
                inOtherHome: true,
                expectedOwnerUID: otherUID,
                willInspect: { _ = Darwin.unlink(appendLink.path) }
            )
        )
        XCTAssertEqual(try String(contentsOf: hostFile, encoding: .utf8), "export SAFE=1\n")

        let readLink = root.appendingPathComponent("runner-read.log")
        try FileManager.default.linkItem(at: hostFile, to: readLink)
        XCTAssertNil(
            RunnerLogs.openForReading(
                readLink.path,
                inOtherHome: true,
                expectedOwnerUID: otherUID,
                willInspect: { _ = Darwin.unlink(readLink.path) }
            )
        )

        // 2. When expectedOwnerUID is set, openForAppending omits O_CREAT so the host never creates
        // a host-owned log file inside the service user's directory.
        let missingLog = root.appendingPathComponent("missing.log")
        XCTAssertThrowsError(
            try RunnerLogs.openForAppending(missingLog.path, inOtherHome: true, expectedOwnerUID: getuid())
        )
        XCTAssertFalse(FileManager.default.fileExists(atPath: missingLog.path))

        // 3. An existing regular file owned by the expected UID succeeds normally for both append and read.
        let ownedLog = root.appendingPathComponent("owned.log")
        try "hello\n".write(to: ownedLog, atomically: true, encoding: .utf8)
        let appendHandle = try RunnerLogs.openForAppending(ownedLog.path, inOtherHome: true, expectedOwnerUID: getuid())
        appendHandle.write(Data("world\n".utf8))
        try appendHandle.close()
        let readHandle = try XCTUnwrap(RunnerLogs.openForReading(ownedLog.path, inOtherHome: true, expectedOwnerUID: getuid()))
        defer { try? readHandle.close() }
        XCTAssertEqual(String(decoding: try readHandle.readToEnd() ?? Data(), as: UTF8.self), "hello\nworld\n")

        // 4. Leading slashes collapse before service-user classification, unknown /Users/<nonexistent>/...
        // paths fail closed, launchCommand creates new logs with 0600 without leaking umask 077 to jobs,
        // and wrapper stderr diagnostics are drained safely without passing a writable file FD.
        XCTAssertTrue(RunnerLogs.isInOtherHome("//Users/_macrunner/.mac-runner/runners/x/runner.log", home: "/Users/alice"))
        XCTAssertTrue(RunnerLogs.isInOtherHome("///Users/_macrunner/.mac-runner/runners/x/runner.log", home: "/Users/alice"))
        XCTAssertEqual(RunnerLogs.otherHomeUsername(for: "/Users/_macrunner/.mac-runner/runners/x/runner.log", home: "/Users/alice"), "_macrunner")
        XCTAssertEqual(RunnerLogs.otherHomeUsername(for: "//Users/_macrunner/.mac-runner/runners/x/runner.log", home: "/Users/alice"), "_macrunner")
        XCTAssertEqual(RunnerLogs.otherHomeUsername(for: "///Users/_macrunner/.mac-runner/runners/x/runner.log", home: "/Users/alice"), "_macrunner")
        XCTAssertNil(RunnerLogs.otherHomeUsername(for: "/Users/alice/.mac-runner/runners/x/runner.log", home: "/Users/alice"))
        XCTAssertNil(RunnerLogs.otherHomeUsername(for: "//Users/alice/.mac-runner/runners/x/runner.log", home: "/Users/alice"))
        let nonexistent = "nonexistent_user_\(UUID().uuidString.prefix(6))"
        XCTAssertThrowsError(try RunnerLogs.openForAppending("/Users/\(nonexistent)/runner.log"))
        XCTAssertThrowsError(try RunnerLogs.openForAppending("//Users/\(nonexistent)/runner.log"))
        XCTAssertNil(RunnerLogs.openForReading("/Users/\(nonexistent)/runner.log"))
        XCTAssertNil(RunnerLogs.openForReading("//Users/\(nonexistent)/runner.log"))

        let script = root.appendingPathComponent("emit-umask.sh")
        try "#!/bin/sh\nread -r stdin_line || true\necho \"stdin=$stdin_line\"\necho \"umask=$(umask)\"\necho \"err-line\" >&2\n".write(to: script, atomically: true, encoding: .utf8)
        XCTAssertEqual(Darwin.chmod(script.path, 0o700), 0)
        let freshLog = root.appendingPathComponent("fresh-redirect.log")
        let cmd = UserIsolationService.launchCommand(
            directory: root.path,
            executable: script.path,
            enableGUI: false,
            logFile: freshLog.path
        )
        let runResult = try ProcessExecutor.run("/bin/zsh", arguments: ["-c", "printf 'stdin-preserved\\n' | { umask 022 && \(cmd); }"])
        XCTAssertTrue(runResult.succeeded, runResult.output)
        let logAttrs = try FileManager.default.attributesOfItem(atPath: freshLog.path)
        let perms = (logAttrs[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(perms, 0o600, "Freshly redirected dedicated-user log must not be world-readable")
        let logText = try String(contentsOf: freshLog, encoding: .utf8)
        XCTAssertTrue(logText.contains("stdin=stdin-preserved"), logText)
        XCTAssertTrue(logText.contains("umask=0022") || logText.contains("umask=022"), logText)
        XCTAssertTrue(logText.contains("err-line"), logText)

        // Reconciling a symlink or FIFO replaces it cleanly without touching symlink targets,
        // while preserving an existing owned regular log file.
        let decoyTarget = root.appendingPathComponent("decoy-target.txt")
        try "untouched\n".write(to: decoyTarget, atomically: true, encoding: .utf8)
        let symlinkLog = root.appendingPathComponent("symlink-runner.log")
        try FileManager.default.createSymbolicLink(at: symlinkLog, withDestinationURL: decoyTarget)
        let svcCmd = ProcessManager.serviceUserLogCommand(logFile: symlinkLog.path, writer: NSUserName())
        let svcResult = try ProcessExecutor.run("/bin/bash", arguments: ["-c", svcCmd])
        XCTAssertTrue(svcResult.succeeded, svcResult.output)
        XCTAssertEqual(try String(contentsOf: decoyTarget, encoding: .utf8), "untouched\n")
        var st = stat()
        XCTAssertEqual(lstat(symlinkLog.path, &st), 0)
        XCTAssertEqual(st.st_mode & S_IFMT, S_IFREG)

        let existingLog = root.appendingPathComponent("existing-runner.log")
        try "prior-line\n".write(to: existingLog, atomically: true, encoding: .utf8)
        let appendCmd = UserIsolationService.launchCommand(
            directory: root.path,
            executable: script.path,
            enableGUI: false,
            logFile: existingLog.path
        )
        let appendResult = try ProcessExecutor.run("/bin/zsh", arguments: ["-c", appendCmd])
        XCTAssertTrue(appendResult.succeeded, appendResult.output)
        let appendedText = try String(contentsOf: existingLog, encoding: .utf8)
        XCTAssertTrue(appendedText.contains("prior-line\n"), appendedText)
        XCTAssertTrue(appendedText.contains("err-line"), appendedText)

        // Even if a FIFO is present when sysopen runs (simulated by checking launchCommand uses
        // O_NOFOLLOW | O_NONBLOCK sysopen + zstat fstat, and testing direct FIFO non-blocking open),
        // opening never hangs waiting for a reader.
        XCTAssertTrue(appendCmd.contains("sysopen -w -a -o creat,nofollow,nonblock"), appendCmd)
        XCTAssertTrue(appendCmd.contains("zstat -H _mr_st -f $_mr_fd"), appendCmd)
        let fifoLog = root.appendingPathComponent("raced-runner.fifo")
        XCTAssertEqual(mkfifo(fifoLog.path, 0o600), 0)
        let fifoProbe = try ProcessExecutor.run(
            "/bin/zsh",
            arguments: ["-c", "zmodload zsh/system && typeset -i fd && sysopen -w -a -o creat,nofollow,nonblock -m 600 -u fd -- '\(fifoLog.path)'"]
        )
        XCTAssertFalse(fifoProbe.succeeded, "Non-blocking sysopen on a FIFO must fail immediately without blocking")

        final class DiagBuffer: @unchecked Sendable {
            private let lock = NSLock()
            private var value = ""
            func append(_ s: String) -> String {
                lock.lock()
                defer { lock.unlock() }
                value += s
                return value
            }
            func snapshot() -> String {
                lock.lock()
                defer { lock.unlock() }
                return value
            }
        }
        let diagPipe = Pipe()
        let buffer = DiagBuffer()
        let done = expectation(description: "wrapper stderr drained")
        ProcessManager.attachWrapperStderrDrain(pipe: diagPipe, runnerId: UUID(), maxDiagnosticBytes: 16) { text in
            if buffer.append(text).contains("[output truncated]") {
                done.fulfill()
            }
        }
        diagPipe.fileHandleForWriting.write(Data("sudo: permission denied\nextra bytes beyond cap\n".utf8))
        try diagPipe.fileHandleForWriting.close()
        wait(for: [done], timeout: 2.0)
        let capturedDiag = buffer.snapshot()
        XCTAssertTrue(capturedDiag.contains("sudo: permission"), capturedDiag)
        XCTAssertTrue(capturedDiag.contains("[output truncated]"), capturedDiag)
    }

    // MARK: - Helpers

    private var isolation: IsolationMode { .dedicatedUser(username: username) }

    private func makeWorkspace(_ id: UUID) throws -> URL {
        let url = RunnerDirectory.directoryURL(for: id, isolation: isolation, currentHome: tempDir, usersRoot: usersRoot)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    /// Runs the real command without sudo, so the test user stands in for the service user.
    private func cleanup(_ runner: Runner, dryRun: Bool) throws -> DiskCleanupReport {
        try DiskCleanupService(homeDirectory: tempDir, usersRoot: usersRoot) { username, command in
            XCTAssertEqual(username, self.username)
            let result = try? ProcessExecutor.run("/bin/bash", arguments: ["-c", command])
            return result?.succeeded == true ? result?.output : nil
        }.cleanup(runners: [runner], globalIsolationMode: isolation, includeSharedCaches: false, dryRun: dryRun)
    }
}
