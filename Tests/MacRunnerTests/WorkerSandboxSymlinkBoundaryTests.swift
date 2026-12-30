import Darwin
import Foundation
import XCTest
@testable import MacRunner

/// Defensive regression tests for WorkerSandbox canonical path validation, symlink SBPL injection
/// resistance, and Seatbelt defense-in-depth rule ordering.
final class WorkerSandboxSymlinkBoundaryTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ditto-sandbox-symlink-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    func testSymlinkedLeaseRootCannotInjectSeatbeltRules() throws {
        let outsideDir = tempDir.appendingPathComponent("outside-secret", isDirectory: true)
        try FileManager.default.createDirectory(at: outsideDir, withIntermediateDirectories: true)
        let outsideSecret = outsideDir.appendingPathComponent("sentinel.txt")
        try "OUTSIDE_SECRET_VALUE".write(to: outsideSecret, atomically: true, encoding: .utf8)

        let hostileTarget = tempDir.appendingPathComponent(
            "lease\"))(allow file-read*)(allow file-read* (subpath \"tail",
            isDirectory: true
        )
        try FileManager.default.createDirectory(at: hostileTarget, withIntermediateDirectories: true)

        let cleanSymlink = tempDir.appendingPathComponent("clean-lease-root")
        try FileManager.default.createSymbolicLink(at: cleanSymlink, withDestinationURL: hostileTarget)

        let config = WorkerSandboxConfig(
            leaseDataRoot: cleanSymlink.path,
            workerBinaryPath: "/bin/cat",
            allowLoopbackIPC: false
        )

        do {
            let profile = try WorkerSandbox.generateSeatbeltProfile(config: config)
            let probe = try WorkerSandbox.runSandboxed(
                profileContent: profile,
                executablePath: "/bin/cat",
                arguments: [outsideSecret.path]
            )
            XCTFail("Expected symlink SBPL injection to be rejected, but profile generated and sandbox-exec exited \(probe.exitCode) with output '\(probe.output)'")
        } catch is WorkerSandboxError {
            // Expected.
        }
    }

    func testSymlinkedWorkerBinaryCannotInjectSeatbeltRules() throws {
        let leaseRoot = tempDir.appendingPathComponent("leases", isDirectory: true)
        try FileManager.default.createDirectory(at: leaseRoot, withIntermediateDirectories: true)

        let hostileBin = tempDir.appendingPathComponent(
            "bin\"))(allow file-read*)(allow file-read* (literal \"tail"
        )
        try "#!/bin/sh\nexit 0\n".write(to: hostileBin, atomically: true, encoding: .utf8)
        XCTAssertEqual(Darwin.chmod(hostileBin.path, 0o700), 0)

        let cleanBinLink = tempDir.appendingPathComponent("clean-worker-bin")
        try FileManager.default.createSymbolicLink(at: cleanBinLink, withDestinationURL: hostileBin)

        let config = WorkerSandboxConfig(
            leaseDataRoot: leaseRoot.path,
            workerBinaryPath: cleanBinLink.path
        )
        XCTAssertThrowsError(try WorkerSandbox.generateSeatbeltProfile(config: config))
    }

    func testSymlinkedRelayCACertWithSBPLTargetIsRejected() throws {
        let hostileCA = tempDir.appendingPathComponent(
            "ca\"))(allow file-read*)(allow file-read* (literal \"tail"
        )
        try "dummy-cert".write(to: hostileCA, atomically: true, encoding: .utf8)

        let cleanCALink = tempDir.appendingPathComponent("clean-ca.pem")
        try FileManager.default.createSymbolicLink(at: cleanCALink, withDestinationURL: hostileCA)

        let leaseRoot = tempDir.appendingPathComponent("leases-ca", isDirectory: true)
        try FileManager.default.createDirectory(at: leaseRoot, withIntermediateDirectories: true)

        XCTAssertThrowsError(
            try WorkerSandbox.validateSandboxPath(cleanCALink.path, label: "relayTLSCACertPath", forbidUserHomes: true)
        ) { error in
            XCTAssertTrue(error is WorkerSandboxError, "Expected WorkerSandboxError, got \(error)")
        }
        XCTAssertThrowsError(
            try WorkerSandbox.relayCACertRule(for: cleanCALink.path)
        ) { error in
            XCTAssertTrue(error is WorkerSandboxError, "Expected WorkerSandboxError, got \(error)")
        }
        XCTAssertThrowsError(
            try WorkerSandbox.generateSeatbeltProfile(
                config: WorkerSandboxConfig(leaseDataRoot: leaseRoot.path, workerBinaryPath: "/bin/cat"),
                relayTLSCACertPath: cleanCALink.path
            )
        ) { error in
            XCTAssertTrue(error is WorkerSandboxError, "Expected WorkerSandboxError, got \(error)")
        }
    }

    func testNonExistentLeafUnderSymlinkToUsersIsRejected() throws {
        let linkToUsers = tempDir.appendingPathComponent("users-alias")
        try FileManager.default.createSymbolicLink(at: linkToUsers, withDestinationURL: URL(fileURLWithPath: "/Users"))

        let escapedLeaseRoot = linkToUsers.appendingPathComponent("nonexistent-lease-\(UUID().uuidString)").path
        XCTAssertTrue(
            WorkerSandbox.canonicalPath(escapedLeaseRoot).hasPrefix("/Users/"),
            "canonicalPath must resolve existing symlink ancestors for non-existent leaves"
        )
        XCTAssertThrowsError(
            try WorkerSandbox.validateSandboxPath(escapedLeaseRoot, label: "leaseDataRoot", forbidUserHomes: true)
        )
        XCTAssertThrowsError(
            try WorkerSandbox.generateSeatbeltProfile(config: WorkerSandboxConfig(leaseDataRoot: escapedLeaseRoot))
        )

        for caseVariant in ["/users/nonexistent-test/leases", "/USERS/nonexistent-test/leases", "/volumes/ext/leases", "/VOLUMES/ext/leases"] {
            XCTAssertThrowsError(
                try WorkerSandbox.validateSandboxPath(caseVariant, label: "leaseDataRoot", forbidUserHomes: true),
                "Must reject case-variant forbidden path \(caseVariant)"
            )
        }
    }

    func testSemicolonAndProtectedReadyFilePathsAreRejected() throws {
        for bad in ["/tmp/a;b", "/tmp/a\tb", "/tmp/a\u{07}b", "/tmp/a\n", "/tmp/a\r\n", " /tmp/a"] {
            XCTAssertThrowsError(
                try WorkerSandbox.validateSandboxPath(bad, label: "leaseDataRoot", forbidUserHomes: true),
                "Must reject \(bad.debugDescription)"
            )
        }

        for protectedPath in [
            "/Library/LaunchDaemons/com.ditto.test.ready.json",
            "/Library/LaunchAgents/com.ditto.test.ready.json",
            "/Applications/com.ditto.test.ready.json",
            "/System/Library/LaunchDaemons/com.ditto.test.ready.json",
            "/library/launchdaemons/com.ditto.test.ready.json"
        ] {
            XCTAssertThrowsError(
                try WorkerSandbox.readyFileRule(for: protectedPath),
                "readyFileRule must refuse protected path \(protectedPath)"
            )
        }

        let leaseRoot = tempDir.appendingPathComponent("valid-leases", isDirectory: true)
        try FileManager.default.createDirectory(at: leaseRoot, withIntermediateDirectories: true)
        let profile = try WorkerSandbox.generateSeatbeltProfile(
            config: WorkerSandboxConfig(leaseDataRoot: leaseRoot.path, workerBinaryPath: "/bin/sh")
        )
        XCTAssertTrue(profile.contains("(deny file-read* file-write* (subpath \"/Users\"))"))
        XCTAssertNoThrow(try WorkerSandbox.readyFileRule(for: tempDir.appendingPathComponent("ready.json").path))
    }

    func testOptionalReadyFileAndCACertRulesPrecedeDefenseInDepthDenies() throws {
        let leaseRoot = tempDir.appendingPathComponent("ordered-leases", isDirectory: true)
        try FileManager.default.createDirectory(at: leaseRoot, withIntermediateDirectories: true)
        let validReady = tempDir.appendingPathComponent("ordered.ready.json").path
        let validCA = tempDir.appendingPathComponent("ordered-ca.pem")
        try "cert".write(to: validCA, atomically: true, encoding: .utf8)

        let profile = try WorkerSandbox.generateSeatbeltProfile(
            config: WorkerSandboxConfig(leaseDataRoot: leaseRoot.path, workerBinaryPath: "/bin/sh"),
            readyFilePath: validReady,
            relayTLSCACertPath: validCA.path
        )
        let denyUsersIdx = try XCTUnwrap(profile.range(of: "(deny file-read* file-write* (subpath \"/Users\"))")?.lowerBound)
        let readyIdx = try XCTUnwrap(profile.range(of: "ordered.ready.json")?.lowerBound)
        let caIdx = try XCTUnwrap(profile.range(of: "ordered-ca.pem")?.lowerBound)
        XCTAssertLessThan(readyIdx, denyUsersIdx, "ready-file allow rule must precede defense-in-depth deny block")
        XCTAssertLessThan(caIdx, denyUsersIdx, "relay CA cert allow rule must precede defense-in-depth deny block")
    }
}
