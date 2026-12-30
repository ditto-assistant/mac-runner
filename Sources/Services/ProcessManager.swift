import Darwin
import Foundation

/// Manages process lifecycle for GitHub Actions runners
///
/// Handles starting and stopping runner processes with different isolation modes.
class ProcessManager {
    private let pidManager = PIDFileManager()
    private let isolationService = UserIsolationService.shared

    /// Starts a runner process and writes its PID to file
    ///
    /// - Parameters:
    ///   - id: Runner UUID
    ///   - executable: Path to the runner executable (run.sh)
    ///   - workingDirectory: Working directory for the process
    ///   - logFile: Path to log file for stdout/stderr
    ///   - isolation: Isolation mode to use
    ///   - enableGUI: Whether to enable GUI access (default: false, headless)
    ///   - openFileLimit: Maximum open file limit to apply before launch
    /// - Returns: The launched Process object
    /// - Throws: Error if process launch or PID write fails
    func startProcess(
        for id: UUID,
        executable: String,
        workingDirectory: String,
        logFile: String,
        isolation: IsolationMode,
        enableGUI: Bool = false,
        openFileLimit: Int
    ) throws -> Process {
        let process: Process

        switch isolation {
        case .none, .container:
            // Append to the existing log (earlier runs and Mac Runner's own
            // events stay visible), rotating it first if it has grown too big.
            RunnerLogs.rotateIfNeeded(logFile)
            RunnerLogs.pruneDiagnostics(runnerDirectory: workingDirectory)
            guard let logHandle = try? RunnerLogs.openForAppending(logFile) else {
                throw RunnerError.startFailed
            }

            // Launch process via bash to set resource limits
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/bash")
            let escapedExec = executable.replacingOccurrences(of: "'", with: "'\\''")
            proc.arguments = ["-c", ResourceLimits.shellCommand("exec '\(escapedExec)'", openFileLimit: openFileLimit)]
            proc.currentDirectoryURL = URL(fileURLWithPath: workingDirectory)
            proc.standardOutput = logHandle
            proc.standardError = logHandle

            let env = RunnerEnvironment.environment(enableGUI: enableGUI)
            try RunnerEnvironment.writePathSnapshot(in: workingDirectory, environment: env)
            proc.environment = env

            do {
                try proc.run()
                process = proc
            } catch {
                // Close log handle if process launch fails
                try? logHandle.close()
                throw error
            }

        case .dedicatedUser(let username):
            // Create log file directory as service user
            try RunnerDirectory.createDirectoryWithSudo(
                at: URL(fileURLWithPath: logFile).deletingLastPathComponent().path,
                owner: username
            )

            RunnerLogs.rotateIfNeeded(logFile, serviceUser: username)
            RunnerLogs.pruneDiagnostics(runnerDirectory: workingDirectory, serviceUser: username)

            // The workspace is owned by the service user, so it creates the log and
            // grants only the host user (via ACL) write access for appending host events.
            // The runner itself redirects stdout/stderr inside the service user's shell so
            // no host-opened writable file descriptor is ever handed across the privilege boundary.
            try ProcessExecutor.runOrThrow(
                "/usr/bin/sudo",
                arguments: UserIsolationService.sudoShellArguments(
                    username: username,
                    shell: "/bin/bash",
                    command: Self.serviceUserLogCommand(logFile: logFile, writer: NSUserName())
                ),
                errorMessage: "Failed to create runner log"
            )

            // Launch process as dedicated user with logging opened directly under the service user's UID.
            // Outer sudo/login-shell stderr (before the service user's shell installs its log redirect)
            // is drained asynchronously into host diagnostics via a Pipe so launch failures stay visible
            // without handing any host-opened writable file descriptor across the privilege boundary.
            // Closing only the write end lets the readabilityHandler observe EOF and close the read end
            // without racing against an active callback if launchAsUser throws.
            let stderrPipe = Pipe()
            Self.attachWrapperStderrDrain(pipe: stderrPipe, runnerId: id)
            do {
                defer { try? stderrPipe.fileHandleForWriting.close() }
                process = try isolationService.launchAsUser(
                    username: username,
                    executable: executable,
                    currentDirectory: workingDirectory,
                    standardOutput: FileHandle.nullDevice,
                    standardError: stderrPipe,
                    enableGUI: enableGUI,
                    openFileLimit: openFileLimit,
                    logFile: logFile
                )
            }
        }

        // Write PID file
        let pid = process.processIdentifier
        try pidManager.writePID(pid, for: id)

        return process
    }

    /// Shell command (run as the service user) that creates the runner log,
    /// readable by all but writable only by its owner and `writer`.
    /// Removes any symlink, non-regular file, or foreign-owned legacy log (for example a
    /// host-owned 0600 log left by an older version) before recreating it under the service user.
    static func serviceUserLogCommand(logFile: String, writer: String) -> String {
        let log = "'" + logFile.replacingOccurrences(of: "'", with: "'\\''") + "'"
        let acl = "'" + "user:\(writer) allow write,append".replacingOccurrences(of: "'", with: "'\\''") + "'"
        let reconcile = "if [ -L \(log) ] || { [ -e \(log) ] && { [ ! -f \(log) ] || [ ! -O \(log) ]; }; }; then rm -f \(log); fi"
        return "\(reconcile) && umask 077 && touch \(log) && chmod 644 \(log) && chmod -N \(log) && chmod +a \(acl) \(log)"
    }

    private final class WrapperStderrState: @unchecked Sendable {
        private let lock = NSLock()
        private let maxBytes: Int
        private var loggedBytes = 0
        private var truncationNoted = false

        init(maxBytes: Int) {
            self.maxBytes = maxBytes
        }

        func consume(_ chunk: Data) -> (emit: Data, noteTruncation: Bool) {
            lock.lock()
            defer { lock.unlock() }
            let remaining = max(0, maxBytes - loggedBytes)
            let toEmit = remaining > 0 ? Data(chunk.prefix(remaining)) : Data()
            loggedBytes += toEmit.count
            let noteTruncation = chunk.count > remaining && !truncationNoted
            if noteTruncation {
                truncationNoted = true
            }
            return (toEmit, noteTruncation)
        }
    }

    /// Asynchronously drains wrapper `stderr` from a dedicated-user `sudo` launch into host stderr
    /// up to `maxDiagnosticBytes` while draining any remaining output to EOF so the child never blocks.
    static func attachWrapperStderrDrain(
        pipe: Pipe,
        runnerId: UUID,
        maxDiagnosticBytes: Int = 16 * 1024,
        sink: @escaping @Sendable (String) -> Void = { line in
            fputs(line, stderr)
        }
    ) {
        let state = WrapperStderrState(maxBytes: maxDiagnosticBytes)
        let reader = pipe.fileHandleForReading
        reader.readabilityHandler = { handle in
            let chunk = handle.availableData
            if chunk.isEmpty {
                handle.readabilityHandler = nil
                try? handle.close()
                return
            }
            let (toEmit, shouldNoteTruncation) = state.consume(chunk)
            if !toEmit.isEmpty {
                let text = String(decoding: toEmit, as: UTF8.self)
                sink("[Runner \(runnerId.uuidString)] launch stderr: \(text)")
            }
            if shouldNoteTruncation {
                sink("[Runner \(runnerId.uuidString)] launch stderr: [output truncated]\n")
            }
        }
    }

    /// Stops a runner process by killing its entire process tree
    ///
    /// - Parameters:
    ///   - id: Runner UUID
    ///   - isolation: Isolation mode used when starting the process
    ///   - inMemoryProcess: Optional in-memory Process object (for GUI)
    /// - Throws: RunnerError.notRunning if process is not found
    func stopProcess(
        for id: UUID,
        isolation: IsolationMode,
        inMemoryProcess: Process? = nil
    ) throws {
        // Get PID from in-memory process or PID file
        let pid: pid_t?
        if let process = inMemoryProcess {
            pid = process.processIdentifier
        } else {
            pid = pidManager.readPID(for: id)
        }

        guard let actualPid = pid else {
            throw RunnerError.notRunning
        }

        // Kill process tree based on isolation mode
        switch isolation {
        case .none, .container:
            ProcessUtils.killProcessTree(actualPid)
        case .dedicatedUser(let username):
            ProcessUtils.killProcessTree(actualPid, serviceUser: username)
        }

        // Clean up PID file
        pidManager.removePID(for: id)
    }

    /// Checks if a runner process is alive
    ///
    /// - Parameter id: Runner UUID
    /// - Returns: true if process is alive, false otherwise
    func isProcessAlive(for id: UUID) -> Bool {
        return pidManager.isRunnerProcessAlive(id)
    }
}
