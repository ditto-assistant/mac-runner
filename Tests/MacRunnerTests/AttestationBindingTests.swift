import Darwin
import Foundation
import XCTest
@testable import MacRunner

/// The attested binary hash, posture and device certificate must describe this process and this moment.
final class AttestationBindingTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("mac-runner-binding-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: tempDir) }

    // MARK: - Running code

    func testBinaryHashIsOnlyReportedForTheCodeThatIsRunning() throws {
        let running = try XCTUnwrap(RunningCode.current())
        let executable = try XCTUnwrap(HostSecurityVerifier.checkCodeSignatureSelf().executablePath)
        let hash = try XCTUnwrap(HostSecurityVerifier.sha256(ofFileAt: executable, containing: running))
        XCTAssertEqual(hash, HostSecurityVerifier.sha256OfFile(atPath: executable))
        XCTAssertEqual(HostSecurityVerifier.checkCodeSignatureSelf().binarySHA256, hash)

        // A different, validly signed program at the same path must not lend its hash to this process.
        let replacement = tempDir.appendingPathComponent("mac-runner")
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: replacement.path)
        XCTAssertNotNil(HostSecurityVerifier.sha256OfFile(atPath: replacement.path))
        XCTAssertNil(HostSecurityVerifier.sha256(ofFileAt: replacement.path, containing: running))

        // The magic number alone, or a truncated directory, is not a match.
        XCTAssertFalse(running.isContained(in: Data([0xFA, 0xDE, 0x0C, 0x02])))
        XCTAssertFalse(running.isContained(in: Data([0xFA, 0xDE, 0x0C, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0])))
    }

    func testKernelFlagsRevealDebuggableProcesses() {
        func code(_ flags: UInt32) -> RunningCode { RunningCode(cdHash: Data(count: 20), flags: flags) }
        XCTAssertTrue(code(0x0001_0001).isHardenedRuntime)
        XCTAssertFalse(code(0x0001_0001).allowsTaskAccess)
        XCTAssertFalse(code(0x1).isHardenedRuntime)
        XCTAssertTrue(code(0x0001_0005).allowsTaskAccess, "Signed for debugging")
        XCTAssertTrue(code(0x1001_0001).allowsTaskAccess, "Has been debugged")
    }

    func testAnyDynamicLinkerVariableCountsAsInjection() {
        for name in ["DYLD_INSERT_LIBRARIES", "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_ROOT_PATH", "dyld_shared_cache_dir"] {
            XCTAssertTrue(HostSecurityVerifier.hasInjectedDYLDEnvironment([name: "/tmp"]), name)
        }
        XCTAssertFalse(HostSecurityVerifier.hasInjectedDYLDEnvironment(["PATH": "/usr/bin", "MY_DYLD_PATH": "x"]))
    }

    func testReleaseSigningRequirementExcludesOtherAppleSignatures() throws {
        var requirement: SecRequirement?
        XCTAssertEqual(
            SecRequirementCreateWithString(HostSecurityVerifier.releaseSigningRequirement as CFString, [], &requirement),
            errSecSuccess
        )
        var system: SecStaticCode?
        SecStaticCodeCreateWithPath(URL(fileURLWithPath: "/usr/bin/true") as CFURL, [], &system)
        // Satisfied "anchor apple generic" before, although it is no Developer ID release.
        XCTAssertNotEqual(SecStaticCodeCheckValidity(try XCTUnwrap(system), [], requirement), errSecSuccess)
    }

    // MARK: - Report freshness

    func testVerifierRejectsAnOldPostureInAFreshReport() throws {
        XCTAssertFalse(try failures().contains { $0 == "host-security-posture-stale" || $0 == "binary-sha256-inconsistent" })
        XCTAssertTrue(try failures(postureAge: 3600).contains("host-security-posture-stale"))
        XCTAssertTrue(try failures(postureAge: -3600).contains("host-security-posture-stale"))
    }

    func testVerifierRejectsAHashThatOnlyOneSideReports() throws {
        XCTAssertTrue(try failures(postureHash: .some(nil)).contains("binary-sha256-inconsistent"))
        XCTAssertTrue(try failures(reportHash: .some(nil)).contains("binary-sha256-inconsistent"))
        XCTAssertFalse(try failures(reportHash: binaryHash.uppercased()).contains("binary-sha256-inconsistent"))
    }

    // MARK: - Device certificate

    func testDeviceIdentifierMustBeAWholeWord() {
        typealias Verifier = ManagedDeviceAttestationVerifier
        for text in ["C02TEST1234", "Mac C02TEST1234", "serial=c02test1234, OU=Fleet", "Device-C02TEST1234"] {
            XCTAssertTrue(Verifier.names(text, identifier: "C02TEST1234"), text)
        }
        for text in ["EVILC02TEST1234SPOOF", "C02TEST12345", "XC02TEST1234", "C02TEST", "\u{3A9}C02TEST1234", "C02TEST1234_1"] {
            XCTAssertFalse(Verifier.names(text, identifier: "C02TEST1234"), text)
        }
    }

    func testDeviceCertificateNeedsAPinnedRoot() throws {
        // Any public root satisfied this check when --mdm-root was left out.
        let pem = try XCTUnwrap(publiclyTrustedCertificate())
        let file = tempDir.appendingPathComponent("cert.pem")
        try pem.write(to: file, atomically: true, encoding: .utf8)
        let posture = HostSecurityVerifier.checkMDMPosture(attestationCertPath: file.path)
        XCTAssertFalse(posture.attestationCertificateChainValid)
        XCTAssertNotNil(posture.attestationError)
        XCTAssertFalse(HostSecurityVerifier.collectPosture(mdmAttestationCertPath: file.path).mdm.attestationCertificateChainValid)
    }

    // MARK: - Helpers

    private let binaryHash = String(repeating: "ab", count: 32)

    private func failures(postureAge: TimeInterval = 0, postureHash: String?? = .none, reportHash: String?? = .none) throws -> [String] {
        let service = HardwareAttestationService(storageDirectory: tempDir.appendingPathComponent("key"), forceSoftwareFallback: true)
        let now = Date()
        var posture = HostSecurityVerifier.collectPosture(attestationService: service)
        posture.collectedAt = now.addingTimeInterval(-postureAge)
        posture.codeSignature.binarySHA256 = postureHash ?? binaryHash
        var report = try service.attest(
            capabilities: HardwareProbeService.collectCapabilities(),
            challengeNonce: "nonce",
            hostSecurityPosture: posture,
            securityTier: .tier2Confidential,
            timestamp: now
        )
        // Breaks the signature too, which is reported separately.
        report.payload.runnerBinarySHA256 = reportHash ?? binaryHash
        return Tier2AttestationVerifier.verify(report, policy: .publicPoolTier2, expectedChallenge: "nonce", now: now).failureReasons
    }

    private func publiclyTrustedCertificate() throws -> String? {
        let bundle = try String(contentsOfFile: "/etc/ssl/cert.pem", encoding: .utf8)
        for block in bundle.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst() {
            guard let end = block.range(of: "-----END CERTIFICATE-----")?.upperBound else { continue }
            let pem = "-----BEGIN CERTIFICATE-----" + block[..<end]
            if ManagedDeviceAttestationVerifier.verifyCertificateChain(
                leafAndIntermediatesData: Data(pem.utf8), pinnedRootsData: nil, strictProductionMode: false
            ).isValid { return pem }
        }
        return nil
    }
}
