import Foundation

struct DiskCleanupReport: Equatable {
    let reclaimedBytes: Int64
    let removedPaths: [String]
    let skippedRunnerNames: [String]
    let dryRun: Bool
}

struct DiskCleanupService {
    private let fileManager: FileManager
    private let homeDirectory: URL
    private let usersRoot: URL
    private let runAsServiceUser: ServiceUserCommand

    /// Runs a shell command as a service user and returns its output, or `nil` if it failed.
    typealias ServiceUserCommand = (_ username: String, _ command: String) -> String?

    init(
        fileManager: FileManager = .default,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        usersRoot: URL = URL(fileURLWithPath: "/Users"),
        runAsServiceUser: @escaping ServiceUserCommand = Self.sudoShell
    ) {
        self.fileManager = fileManager
        self.homeDirectory = homeDirectory
        self.usersRoot = usersRoot
        self.runAsServiceUser = runAsServiceUser
    }

    private static func sudoShell(username: String, command: String) -> String? {
        guard UserIsolationService.isValidUsername(username) else { return nil }
        let result = try? ProcessExecutor.run(
            "/usr/bin/sudo",
            arguments: UserIsolationService.sudoShellArguments(username: username, shell: "/bin/bash", command: command),
            timeout: 120
        )
        guard let result, result.succeeded else { return nil }
        return result.output
    }

    func availableDiskBytes() -> Int64? {
        let values = try? homeDirectory.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        return values?.volumeAvailableCapacityForImportantUsage
    }

    func cleanup(
        runners: [Runner],
        globalIsolationMode: IsolationMode,
        includeSharedCaches: Bool,
        dryRun: Bool
    ) throws -> DiskCleanupReport {
        var candidates: [URL] = []
        var skipped: [String] = []
        var reclaimedBytes: Int64 = 0
        var removedPaths: [String] = []

        for runner in runners {
            guard runner.status != .running && !runner.busy else {
                skipped.append(runner.name)
                continue
            }

            let isolation = runner.effectiveIsolationMode(global: globalIsolationMode)
            let runnerDirectory = RunnerDirectory.directoryURL(
                for: runner.id, isolation: isolation, currentHome: homeDirectory, usersRoot: usersRoot
            )
            switch isolation {
            case .container:
                continue
            case .none:
                candidates.append(runnerDirectory.appendingPathComponent("_work", isDirectory: true))
            case .dedicatedUser(let username):
                // CI jobs own everything below this home and can replace `_work` with a link to the
                // host user's files, so it is only ever touched with the service user's own rights.
                let command = Self.workspaceCleanupCommand(runnerDirectory: runnerDirectory.path, dryRun: dryRun)
                guard let output = runAsServiceUser(username, command) else {
                    print("Could not clean up the workspace of runner '\(runner.name)'.")
                    continue
                }
                let cleaned = Self.parseWorkspaceCleanup(output, runnerDirectory: runnerDirectory)
                reclaimedBytes += cleaned.bytes
                removedPaths.append(contentsOf: cleaned.paths)
            }
        }

        // Shared caches can be in use by any job, so only touch them when every
        // configured runner is stopped and idle.
        if includeSharedCaches && skipped.isEmpty {
            candidates.append(contentsOf: sharedCICacheDirectories())
        }

        for directory in candidates where fileManager.fileExists(atPath: directory.path) {
            let children = (try? fileManager.contentsOfDirectory(
                at: directory,
                includingPropertiesForKeys: nil,
                options: []
            )) ?? []

            for child in children {
                reclaimedBytes += allocatedSize(of: child)
                removedPaths.append(child.path)
                if !dryRun {
                    try fileManager.removeItem(at: child)
                }
            }
        }

        return DiskCleanupReport(
            reclaimedBytes: reclaimedBytes,
            removedPaths: removedPaths.sorted(),
            skippedRunnerNames: skipped.sorted(),
            dryRun: dryRun
        )
    }

    private static let outputMarker = "mac-runner-cleanup"

    /// Prints a marker, the size of `_work` in KiB and its entries, then empties it unless `dryRun`.
    static func workspaceCleanupCommand(runnerDirectory: String, dryRun: Bool) -> String {
        let quoted = "'" + runnerDirectory.replacingOccurrences(of: "'", with: "'\\''") + "'"
        let list = "/usr/bin/find . -mindepth 1 -maxdepth 1"
        return """
        cd \(quoted) 2>/dev/null || exit 0; \
        [ -d _work ] && [ ! -L _work ] && cd _work || exit 0; \
        echo "\(outputMarker) $(/usr/bin/du -sk . 2>/dev/null | /usr/bin/cut -f1)"; \
        \(list) -print 2>/dev/null\(dryRun ? "" : "; \(list) -exec /bin/rm -rf {} +")
        """
    }

    /// The output is written by the service user's shell, so it is only ever used for reporting.
    static func parseWorkspaceCleanup(_ output: String, runnerDirectory: URL) -> (bytes: Int64, paths: [String]) {
        let lines = output.split(separator: "\n").map { $0.filter { !$0.isNewline && $0.asciiValue.map { $0 >= 0x20 } ?? true } }
        guard let start = lines.firstIndex(where: { $0.hasPrefix(outputMarker + " ") }) else { return (0, []) }
        let kibibytes = Int64(lines[start].dropFirst(outputMarker.count + 1)) ?? 0
        let work = runnerDirectory.appendingPathComponent("_work", isDirectory: true)
        let paths = lines[(start + 1)...].filter { $0.hasPrefix("./") }.map { work.path + "/" + $0.dropFirst(2) }
        guard !paths.isEmpty, kibibytes >= 0, kibibytes < Int64.max / 1024 else { return (0, paths) }
        return (kibibytes * 1024, paths)
    }

    private func sharedCICacheDirectories() -> [URL] {
        [
            homeDirectory.appendingPathComponent(".cache", isDirectory: true),
            homeDirectory.appendingPathComponent(".npm/_cacache", isDirectory: true),
            homeDirectory.appendingPathComponent(".npm/_npx", isDirectory: true),
            homeDirectory.appendingPathComponent(".cargo/registry/cache", isDirectory: true),
            homeDirectory.appendingPathComponent(".cargo/git", isDirectory: true),
            homeDirectory.appendingPathComponent(".gradle/caches", isDirectory: true),
            homeDirectory.appendingPathComponent("Library/Caches/Homebrew", isDirectory: true),
            homeDirectory.appendingPathComponent("Library/Caches/go-build", isDirectory: true),
            homeDirectory.appendingPathComponent("Library/Caches/org.swift.swiftpm", isDirectory: true),
            homeDirectory.appendingPathComponent("Library/Developer/Xcode/DerivedData", isDirectory: true)
        ]
    }

    private func allocatedSize(of url: URL) -> Int64 {
        guard let enumerator = fileManager.enumerator(
            at: url,
            includingPropertiesForKeys: [.totalFileAllocatedSizeKey, .fileAllocatedSizeKey],
            options: [.skipsPackageDescendants]
        ) else {
            let values = try? url.resourceValues(forKeys: [.totalFileAllocatedSizeKey, .fileAllocatedSizeKey])
            return Int64(values?.totalFileAllocatedSize ?? values?.fileAllocatedSize ?? 0)
        }

        var total: Int64 = 0
        while let item = enumerator.nextObject() as? URL {
            let values = try? item.resourceValues(forKeys: [.totalFileAllocatedSizeKey, .fileAllocatedSizeKey])
            total += Int64(values?.totalFileAllocatedSize ?? values?.fileAllocatedSize ?? 0)
        }
        return total
    }
}
