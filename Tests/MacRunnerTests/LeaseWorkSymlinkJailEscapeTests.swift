import Darwin
import Foundation
import XCTest
@testable import MacRunner

/// Regression tests verifying that `SandboxedWorkspaceExecutor` keeps lease `work`/`tmp`
/// directories pinned and immutable so a sandboxed `exec` job cannot replace them with
/// symlinks to execute sibling-lease or host binaries or probe `/Users`.
final class LeaseWorkSymlinkJailEscapeTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = URL(fileURLWithPath: "/private/tmp")
            .appendingPathComponent("mr-work-jail-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    private func runExec(
        _ executor: SandboxedWorkspaceExecutor,
        lease: String,
        argv: [String],
        cwd: String? = nil
    ) async -> WorkerJobOutcome {
        var payload: [String: WorkerJSONValue] = [
            "argv": .array(argv.map(WorkerJSONValue.string)),
            "timeoutSeconds": .int(10)
        ]
        if let cwd {
            payload["cwd"] = .string(cwd)
        }
        return await executor.execute(job: MacComputeJobView(
            id: UUID().uuidString,
            leaseId: lease,
            nodeId: "node-1",
            kind: "exec",
            payload: .object(payload)
        ))
    }

    private func stdout(_ outcome: WorkerJobOutcome) -> String {
        guard case .object(let fields)? = outcome.result,
              case .string(let value)? = fields["stdout"] else { return "" }
        return value
    }

    func testTenantExecCannotReplaceOrRenameWorkAndTmpToEscapeLeaseJail() async throws {
        let root = tempDir.appendingPathComponent("leases-exec", isDirectory: true)
        let executor = try SandboxedWorkspaceExecutor(leaseRoot: root.path, maxSlots: 2, enforceSeatbeltOnExec: true)

        // Seed sibling lease-b with an executable script.
        let writeB = await executor.execute(job: MacComputeJobView(
            id: UUID().uuidString,
            leaseId: "lease-b",
            nodeId: "node-1",
            kind: "write_file",
            payload: .object([
                "path": .string("tool.sh"),
                "dataBase64": .string(Data("#!/bin/sh\necho SIBLING_SECRET_OUTPUT\n".utf8).base64EncodedString())
            ])
        ))
        XCTAssertEqual(writeB.status, "completed", writeB.error ?? "")
        let siblingWork = try await executor.leaseWorkDirectory(for: "lease-b")
        let siblingTool = (siblingWork as NSString).appendingPathComponent("tool.sh")
        XCTAssertEqual(Darwin.chmod(siblingTool, 0o700), 0)

        // Seed a host script outside any lease (and outside /Users and /Volumes).
        let hostTool = root.appendingPathComponent("host-tool.sh")
        try "#!/bin/sh\necho HOST_TOOL_OUTPUT\n".write(to: hostTool, atomically: true, encoding: .utf8)
        XCTAssertEqual(Darwin.chmod(hostTool.path, 0o700), 0)

        // 1. Inside Seatbelt, lease-a must not be able to rmdir or rename $HOME/work or $HOME/tmp.
        let rmdirWork = await runExec(
            executor,
            lease: "lease-a",
            argv: ["/bin/sh", "-c", "rmdir \"$HOME/work\" && ln -s / \"$HOME/work\""]
        )
        let mvWork = await runExec(
            executor,
            lease: "lease-a",
            argv: ["/bin/sh", "-c", "mv \"$HOME/work\" \"$HOME/work.moved\""]
        )
        let mvTmp = await runExec(
            executor,
            lease: "lease-a",
            argv: ["/bin/sh", "-c", "mv \"$HOME/tmp\" \"$HOME/tmp.moved\""]
        )

        for (label, outcome) in [("rmdir work", rmdirWork), ("mv work", mvWork), ("mv tmp", mvTmp)] {
            if case .object(let fields)? = outcome.result, case .int(let code)? = fields["exitCode"] {
                XCTAssertNotEqual(code, 0, "\(label) must be denied by Seatbelt")
            } else {
                XCTFail("\(label) did not return an exitCode: \(outcome)")
            }
        }

        let baseA = try await executor.leaseBaseDirectory(for: "lease-a")
        let workA = try await executor.leaseWorkDirectory(for: "lease-a")
        let tmpA = (baseA as NSString).appendingPathComponent("tmp")

        var st = stat()
        XCTAssertEqual(lstat(workA, &st), 0)
        XCTAssertEqual(st.st_mode & S_IFMT, S_IFDIR, "Sandboxed exec must not replace $HOME/work with a symlink")
        XCTAssertEqual(lstat(tmpA, &st), 0)
        XCTAssertEqual(st.st_mode & S_IFMT, S_IFDIR, "Sandboxed exec must not replace $HOME/tmp with a symlink")
        XCTAssertFalse(FileManager.default.fileExists(atPath: (baseA as NSString).appendingPathComponent("work.moved")))
        XCTAssertFalse(FileManager.default.fileExists(atPath: (baseA as NSString).appendingPathComponent("tmp.moved")))

        // 2. Host-side defense-in-depth: even if work is pre-planted as a symlink to "/",
        // lease-a must fail closed and never execute sibling lease or host binaries.
        try FileManager.default.removeItem(atPath: workA)
        try FileManager.default.createSymbolicLink(atPath: workA, withDestinationPath: "/")

        let siblingExec = await runExec(executor, lease: "lease-a", argv: ["/work" + siblingTool])
        XCTAssertEqual(siblingExec.status, "failed", "Must refuse sibling tool via symlinked work; stdout=\(stdout(siblingExec))")
        XCTAssertFalse(stdout(siblingExec).contains("SIBLING_SECRET_OUTPUT"))

        let hostExec = await runExec(executor, lease: "lease-a", argv: ["/work" + hostTool.path])
        XCTAssertEqual(hostExec.status, "failed", "Must refuse host tool via symlinked work; stdout=\(stdout(hostExec))")
        XCTAssertFalse(stdout(hostExec).contains("HOST_TOOL_OUTPUT"))

        // 3. Pointing work directly to lease-b/work must fail closed for /work/, ./, and bare names.
        try FileManager.default.removeItem(atPath: workA)
        try FileManager.default.createSymbolicLink(atPath: workA, withDestinationPath: siblingWork)

        for argv in [["/work/tool.sh"], ["./tool.sh"], ["tool.sh"]] {
            let outcome = await runExec(executor, lease: "lease-a", argv: argv)
            XCTAssertEqual(outcome.status, "failed", "Must refuse \(argv) when work is symlinked; stdout=\(stdout(outcome))")
            XCTAssertFalse(stdout(outcome).contains("SIBLING_SECRET_OUTPUT"))
        }
    }

    func testWorkSymlinkCannotProbeUserHomeOrEscapeCwd() async throws {
        let root = tempDir.appendingPathComponent("leases-oracle", isDirectory: true)
        let executor = try SandboxedWorkspaceExecutor(leaseRoot: root.path, maxSlots: 2, enforceSeatbeltOnExec: true)
        _ = await runExec(executor, lease: "lease-a", argv: ["/usr/bin/true"])

        let workA = try await executor.leaseWorkDirectory(for: "lease-a")
        try FileManager.default.removeItem(atPath: workA)
        try FileManager.default.createSymbolicLink(atPath: workA, withDestinationPath: "/")

        let homePath = FileManager.default.homeDirectoryForCurrentUser.path
        if homePath.hasPrefix("/Users/") {
            let cwdProbe = await runExec(executor, lease: "lease-a", argv: ["/usr/bin/true"], cwd: "/work" + homePath)
            XCTAssertEqual(cwdProbe.status, "failed", "cwd into /Users via symlinked work must be rejected")
        }

        let nilCwd = await runExec(executor, lease: "lease-a", argv: ["/usr/bin/true"], cwd: nil)
        XCTAssertEqual(nilCwd.status, "failed", "exec with nil cwd must refuse symlinked work")
    }

    func testProfileGeneratorRejectsExternalExecutableAndPreservesNormalWorkspaceOps() async throws {
        let root = tempDir.appendingPathComponent("leases-profile", isDirectory: true)
        let leaseA = root.appendingPathComponent("lease-a", isDirectory: true)
        let leaseB = root.appendingPathComponent("lease-b", isDirectory: true)
        try FileManager.default.createDirectory(at: leaseA.appendingPathComponent("work"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: leaseB.appendingPathComponent("work"), withIntermediateDirectories: true)

        let siblingTool = leaseB.appendingPathComponent("work/tool.sh").path
        XCTAssertThrowsError(
            try SandboxedWorkspaceExecutor.generateLeaseExecSeatbeltProfile(
                leaseDir: leaseA.path,
                executablePath: siblingTool
            ),
            "generateLeaseExecSeatbeltProfile must refuse executables outside lease and system tool directories"
        )
        XCTAssertThrowsError(
            try SandboxedWorkspaceExecutor.generateLeaseExecSeatbeltProfile(
                leaseDir: "/",
                executablePath: "/usr/bin/true"
            ),
            "generateLeaseExecSeatbeltProfile must refuse root '/' as leaseDir"
        )
        let symlinkedLease = root.appendingPathComponent("lease-link")
        try FileManager.default.createSymbolicLink(atPath: symlinkedLease.path, withDestinationPath: leaseA.path)
        XCTAssertThrowsError(
            try SandboxedWorkspaceExecutor.generateLeaseExecSeatbeltProfile(
                leaseDir: symlinkedLease.path,
                executablePath: "/usr/bin/true"
            ),
            "generateLeaseExecSeatbeltProfile must refuse symlinked leaseDir"
        )

        // Normal file, subdirectory, tmp, and $HOME dotfile writes must still work.
        let executor = try SandboxedWorkspaceExecutor(leaseRoot: root.path, maxSlots: 2, enforceSeatbeltOnExec: true)
        let normal = await runExec(
            executor,
            lease: "lease-a",
            argv: [
                "/bin/sh", "-c",
                "mkdir -p sub && echo ok > sub/a.txt && mv sub/a.txt sub/b.txt && echo tmp > \"$TMPDIR/t.txt\" && echo dot > \"$HOME/.cfg\" && cat sub/b.txt"
            ]
        )
        XCTAssertEqual(normal.status, "completed", normal.error ?? "")
        XCTAssertEqual(stdout(normal), "ok\n")
    }

    func testEnsureLeaseDirectoriesRejectsSymlinkedTmpDirectory() async throws {
        let root = tempDir.appendingPathComponent("leases-tmp", isDirectory: true)
        let externalDir = tempDir.appendingPathComponent("external-tmp", isDirectory: true)
        try FileManager.default.createDirectory(at: externalDir, withIntermediateDirectories: true)

        let executor = try SandboxedWorkspaceExecutor(leaseRoot: root.path, maxSlots: 2, enforceSeatbeltOnExec: true)
        _ = await runExec(executor, lease: "lease-a", argv: ["/usr/bin/true"])

        let baseA = try await executor.leaseBaseDirectory(for: "lease-a")
        let tmpA = (baseA as NSString).appendingPathComponent("tmp")
        try FileManager.default.removeItem(atPath: tmpA)
        try FileManager.default.createSymbolicLink(atPath: tmpA, withDestinationPath: externalDir.path)

        let outcome = await runExec(executor, lease: "lease-a", argv: ["/usr/bin/true"])
        XCTAssertEqual(outcome.status, "failed", "exec must fail closed when lease tmp directory is a symlink")
    }
}
