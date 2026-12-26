import CryptoKit
import Darwin
import Foundation

/// The kernel's own record of the code this process runs. Unlike the executable's path, it cannot be
/// changed by replacing the file on disk.
struct RunningCode: Equatable {
    /// Truncated hash of the code directory the kernel validated at launch.
    let cdHash: Data
    let isHardenedRuntime: Bool
    /// Another process may read this one's memory: it was signed for debugging, or has been debugged.
    let allowsTaskAccess: Bool

    // <sys/codesign.h> and <kern/cs_blobs.h>, which Swift does not import.
    private static let statusOperation: UInt32 = 0
    private static let cdHashOperation: UInt32 = 5
    private static let cdHashLength = 20
    private static let getTaskAllowFlag: UInt32 = 0x4
    private static let hardenedRuntimeFlag: UInt32 = 0x10000
    private static let debuggedFlag: UInt32 = 0x1000_0000
    private static let codeDirectoryMagic = Data([0xFA, 0xDE, 0x0C, 0x02])

    private typealias CSOps = @convention(c) (pid_t, UInt32, UnsafeMutableRawPointer?, Int) -> Int32

    /// `nil` when the kernel cannot answer, which callers must treat as unverified.
    static func current() -> RunningCode? {
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "csops") else { return nil }
        let csops = unsafeBitCast(symbol, to: CSOps.self)
        var flags: UInt32 = 0
        var hash = [UInt8](repeating: 0, count: cdHashLength)
        guard csops(getpid(), statusOperation, &flags, MemoryLayout<UInt32>.size) == 0,
              csops(getpid(), cdHashOperation, &hash, hash.count) == 0 else { return nil }
        return RunningCode(cdHash: Data(hash), flags: flags)
    }

    init(cdHash: Data, flags: UInt32) {
        self.cdHash = cdHash
        isHardenedRuntime = flags & Self.hardenedRuntimeFlag != 0
        allowsTaskAccess = flags & (Self.getTaskAllowFlag | Self.debuggedFlag) != 0
    }

    /// Whether `executable` holds the code directory with this hash, in any architecture slice.
    func isContained(in executable: Data) -> Bool {
        var searchStart = executable.startIndex
        while let magic = executable.range(of: Self.codeDirectoryMagic, in: searchStart..<executable.endIndex) {
            searchStart = magic.upperBound
            guard executable.distance(from: magic.upperBound, to: executable.endIndex) >= 4 else { return false }
            let length = executable[magic.upperBound..<(magic.upperBound + 4)].reduce(0) { $0 << 8 | Int($1) }
            guard length >= 44, length <= executable.distance(from: magic.lowerBound, to: executable.endIndex) else { continue }
            let directory = executable[magic.lowerBound..<(magic.lowerBound + length)]
            if Data(SHA256.hash(data: directory).prefix(cdHash.count)) == cdHash { return true }
        }
        return false
    }
}
