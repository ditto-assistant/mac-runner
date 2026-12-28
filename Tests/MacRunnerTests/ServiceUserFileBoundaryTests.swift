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
