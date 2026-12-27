import CryptoKit
import Foundation
import XCTest
@testable import MacRunner

final class SN118NodeClientTests: XCTestCase {
    private let hotkey = "5CLUBKGj51rvKT4N2QbCQYsDjJtvp6ZMCapTo2Di6mgV3bVR"

    /// The same text is spelled out in the platform's `test_mac_compute.py`.
    func testSigningBytesMatchThePlatformContract() {
        let beat = SN118Heartbeat(
            nodeId: "node-0123456789abcdef0123456789abcdef",
            minerHotkey: hotkey,
            availableVmSlots: 1,
            maxVmSlots: 2,
            draining: true,
            sequence: 1_798_000_000_123
        )
        XCTAssertEqual(String(decoding: beat.signingData, as: UTF8.self), """
        mac-runner:sn118-heartbeat:v1
        node_id=node-0123456789abcdef0123456789abcdef
        miner_hotkey=\(hotkey)
        sequence=1798000000123
        available_vm_slots=1
        max_vm_slots=2
        paused=0
        draining=1
        unscheduled_restart=0
        challenge=
        attestation_sha256=
        """)
    }

    func testHeartbeatsAreSignedByTheNodeKeyAndNeverRepeatASequence() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("sn118-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let service = HardwareAttestationService(storageDirectory: directory, forceSoftwareFallback: true)
        let client = SN118NodeClient(hotkey: hotkey, attestationService: service)

        // The clock stands still and then steps back.
        let now = Date(timeIntervalSince1970: 1_798_000_000)
        var sequences: [Int64] = []
        for clock in [now, now, now.addingTimeInterval(-60), now.addingTimeInterval(5)] {
            let beat = try await client.signedHeartbeat(availableSlots: 9, maxSlots: 2, now: clock)
            let signature = try P256.Signing.ECDSASignature(
                derRepresentation: XCTUnwrap(Data(base64Encoded: beat.signatureBase64))
            )
            XCTAssertTrue(try service.publicKey().isValidSignature(signature, for: beat.signingData))
            XCTAssertEqual(beat.nodeId, try service.nodeID())
            XCTAssertEqual(beat.availableVmSlots, 2)
            var changed = beat
            changed.draining = true
            XCTAssertFalse(try service.publicKey().isValidSignature(signature, for: changed.signingData))
            sequences.append(beat.sequence)
        }
        XCTAssertEqual(sequences, sequences.sorted())
        XCTAssertEqual(Set(sequences).count, sequences.count)
        XCTAssertEqual(sequences.last, 1_798_000_005_000)

        let drain = try await client.signedHeartbeat(availableSlots: 2, maxSlots: 2, draining: true)
        XCTAssertEqual(drain.availableVmSlots, 0)
    }

    func testOnlyAWellFormedChallengeIsSigned() {
        let good = String(repeating: "0a", count: 32)
        XCTAssertTrue(SN118NodeClient.isValidChallenge(good))
        for bad in ["", good + "\n", good.uppercased(), String(good.dropLast()), good + "0"] {
            XCTAssertFalse(SN118NodeClient.isValidChallenge(bad), bad)
        }
    }

    func testExtremeClocksStayInRange() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("sn118-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let client = SN118NodeClient(
            hotkey: hotkey,
            attestationService: HardwareAttestationService(storageDirectory: directory, forceSoftwareFallback: true)
        )
        for clock in [Date.distantPast, Date.distantFuture, Date(timeIntervalSince1970: 1e30)] {
            let beat = try await client.signedHeartbeat(availableSlots: 1, maxSlots: 1, now: clock)
            XCTAssertTrue((1...9_007_199_254_740_991).contains(beat.sequence))
        }
    }

    func testWireFieldNames() throws {
        let beat = SN118Heartbeat(nodeId: "n", minerHotkey: "h", availableVmSlots: 0, maxVmSlots: 1, sequence: 1)
        let object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(beat)) as? [String: Any]
        XCTAssertEqual(Set(try XCTUnwrap(object).keys), [
            "node_id", "miner_hotkey", "available_vm_slots", "max_vm_slots", "paused", "draining",
            "unscheduled_restart", "sequence", "signature_base64"
        ])
    }

    func testHotkeyOption() {
        let base = ["--backend-url", "https://api.example.test", "--sn118-hotkey"]
        let env = ["DITTO_API_TOKEN": "test-token"]
        guard case .success(let command) = WorkerCommand.parse(base + [hotkey], environment: env) else {
            return XCTFail("valid hotkey refused")
        }
        XCTAssertEqual(command.toDaemonConfig().sn118Hotkey, hotkey)
        for bad in ["", "short", hotkey + "\n", hotkey + "\nnode_id=x", String(repeating: "0", count: 48)] {
            if case .success = WorkerCommand.parse(base + [bad], environment: env) { XCTFail("accepted '\(bad)'") }
        }
    }
}
