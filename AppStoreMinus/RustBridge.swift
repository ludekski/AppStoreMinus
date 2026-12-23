import Foundation

struct InstalledAppStatus: Sendable {
    let installed: Bool
    let short_version: String
    let build_version: String
}

extension InstalledAppStatus: nonisolated Decodable {}

/// Thin Swift wrapper around the Rust C-ABI, with a local MobileInstallation
/// fallback when `pairingPath` is empty (TrollStore / TrollStore Lite).
enum RustBridge {
    typealias ProgressCallback = @convention(c) (Int32, UnsafePointer<CChar>?) -> Void

    /// Serial queue so concurrent installs can't clobber `CallbackBox.current`
    /// or fight over the device tunnel.
    nonisolated private static let installQueue = DispatchQueue(label: "appstoreminus.rustbridge.install")

    /// Install an IPA. The callback may be invoked from a background thread.
    nonisolated static func install(
        pairingPath: String,
        ipaPath: String,
        onProgress: @Sendable @escaping (Int32, String?) -> Void
    ) -> Int32 {
        if pairingPath.isEmpty {
            return installQueue.sync {
                TrollStoreInstaller.install(ipaURL: URL(fileURLWithPath: ipaPath), onProgress: onProgress)
            }
        }

        // Keep the closure alive for the duration of the call.
        let box = CallbackBox(onProgress)
        let cb: ProgressCallback = { pct, msgPtr in
            let msg = msgPtr.map { String(cString: $0) }
            CallbackBox.withCurrent { $0?.deliver(pct, msg) }
        }

        return installQueue.sync {
            pairingPath.withCString { pairingC in
                ipaPath.withCString { ipaC in
                    CallbackBox.setCurrent(box)
                    defer { CallbackBox.setCurrent(nil) }
                    return install_encrypted_ipa(pairingC, ipaC, cb)
                }
            }
        }
    }

    /// Query `installation_proxy` over remote pairing / RSD for `bundleId`,
    /// or query local LaunchServices when `pairingPath` is empty.
    nonisolated static func checkInstalledApp(
        pairingPath: String,
        bundleId: String
    ) -> InstalledAppStatus? {
        if pairingPath.isEmpty {
            return TrollStoreInstaller.checkInstalledApp(bundleId: bundleId)
        }

        guard let rawPtr = pairingPath.withCString({ pPtr in
            bundleId.withCString { bPtr in
                check_installed_app(pPtr, bPtr)
            }
        }) else {
            return nil
        }
        defer { free_c_string(rawPtr) }

        let jsonString = String(cString: rawPtr)
        guard let data = jsonString.data(using: .utf8) else {
            return nil
        }
        return try? JSONDecoder().decode(InstalledAppStatus.self, from: data)
    }
}

// MARK: - TrollStore / TrollStore Lite Local Install & Lookup

private enum TrollStoreInstaller {
    private typealias MobileInstallationInstallFn = @convention(c) (
        CFURL,
        CFDictionary,
        AnyObject?, // Objective-C progress block
        AnyObject?
    ) -> Int32

    private typealias MsgSendClassFn = @convention(c) (AnyClass, Selector) -> AnyObject?
    private typealias MsgSendIdIdFn = @convention(c) (AnyObject, Selector, AnyObject) -> AnyObject?
    private typealias MsgSendIdFn = @convention(c) (AnyObject, Selector) -> AnyObject?
    private typealias MsgSendRespondsFn = @convention(c) (AnyObject, Selector, Selector) -> Bool

    nonisolated(unsafe) private static let objcMsgSendSym: UnsafeMutableRawPointer? = {
        guard let handle = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY) else { return nil }
        return dlsym(handle, "objc_msgSend")
    }()

    /// Sends `respondsToSelector:` through objc_msgSend so every private
    /// LSApplicationWorkspace / LSApplicationProxy selector is verified before
    /// use — an unrecognized selector would otherwise raise an uncatchable
    /// NSException and abort the process.
    nonisolated private static func responds(to selector: Selector, on object: AnyObject) -> Bool {
        guard let msgSendSym = objcMsgSendSym else { return false }
        let fn = unsafeBitCast(msgSendSym, to: MsgSendRespondsFn.self)
        return fn(object, NSSelectorFromString("respondsToSelector:"), selector)
    }

    nonisolated static func checkInstalledApp(bundleId: String) -> InstalledAppStatus? {
        guard !bundleId.isEmpty,
              let msgSendSym = objcMsgSendSym,
              let workspaceClass: AnyClass = NSClassFromString("LSApplicationWorkspace")
        else {
            return nil
        }

        let msgSendClass = unsafeBitCast(msgSendSym, to: MsgSendClassFn.self)
        let msgSendIdId = unsafeBitCast(msgSendSym, to: MsgSendIdIdFn.self)
        let msgSendId = unsafeBitCast(msgSendSym, to: MsgSendIdFn.self)

        let defaultWorkspaceSel = NSSelectorFromString("defaultWorkspace")
        guard responds(to: defaultWorkspaceSel, on: workspaceClass),
              let workspace = msgSendClass(workspaceClass, defaultWorkspaceSel)
        else {
            return nil
        }

        let proxySel = NSSelectorFromString("applicationProxyForIdentifier:")
        guard responds(to: proxySel, on: workspace) else {
            return nil
        }
        guard let proxy = msgSendIdId(workspace, proxySel, bundleId as NSString) else {
            return InstalledAppStatus(installed: false, short_version: "", build_version: "")
        }

        let bundleURLSel = NSSelectorFromString("bundleURL")
        guard responds(to: bundleURLSel, on: proxy),
              msgSendId(proxy, bundleURLSel) != nil
        else {
            return InstalledAppStatus(installed: false, short_version: "", build_version: "")
        }

        let shortVersionSel = NSSelectorFromString("shortVersionString")
        let bundleVersionSel = NSSelectorFromString("bundleVersion")
        let shortVersion = responds(to: shortVersionSel, on: proxy)
            ? (msgSendId(proxy, shortVersionSel) as? String) ?? ""
            : ""
        let bundleVersion = responds(to: bundleVersionSel, on: proxy)
            ? (msgSendId(proxy, bundleVersionSel) as? String) ?? ""
            : ""

        return InstalledAppStatus(
            installed: true,
            short_version: shortVersion,
            build_version: bundleVersion
        )
    }

    nonisolated static func install(
        ipaURL: URL,
        onProgress: @Sendable @escaping (Int32, String?) -> Void
    ) -> Int32 {
        let fm = FileManager.default
        let stagingDir: URL
        do {
            stagingDir = try makeStagingDirectory(fileManager: fm)
        } catch {
            onProgress(-1, "Failed to create staging directory: \(error.localizedDescription)")
            return -1
        }
        defer { try? fm.removeItem(at: stagingDir) }

        onProgress(5, "Extracting IPA for TrollStore install…")
        let extractedAppURL: URL
        do {
            extractedAppURL = try extractAppBundle(from: ipaURL, into: stagingDir)
        } catch {
            onProgress(-1, "Failed to extract IPA: \(error.localizedDescription)")
            return -2
        }

        guard let handle = dlopen(
            "/System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation",
            RTLD_LAZY
        ) else {
            onProgress(-1, "Failed to load MobileInstallation.framework")
            return -3
        }
        defer { dlclose(handle) }

        guard let sym = dlsym(handle, "MobileInstallationInstallForLaunchServices") else {
            onProgress(-1, "MobileInstallationInstallForLaunchServices symbol not found")
            return -4
        }

        let installFn = unsafeBitCast(sym, to: MobileInstallationInstallFn.self)

        // Build ObjC progress block: ^(NSDictionary *dict)
        let progressBlock: @convention(block) (NSDictionary?) -> Void = { info in
            guard let info else { return }
            let pct = (info["PercentComplete"] as? NSNumber)?.int32Value ?? -1
            let status = info["Status"] as? String
            onProgress(pct, status)
        }
        let blockObj: AnyObject = progressBlock as AnyObject

        let options: NSDictionary = [
            "PackageType": "Customer"
        ]

        onProgress(15, "Installing via MobileInstallation…")
        let status = installFn(
            extractedAppURL as CFURL,
            options as CFDictionary,
            blockObj,
            nil
        )

        if status == 0 {
            onProgress(100, "Installed via MobileInstallation")
        } else {
            onProgress(-1, "MobileInstallationInstallForLaunchServices failed (status=\(status))")
        }
        return status
    }

    nonisolated private static func extractAppBundle(from ipaURL: URL, into stagingDir: URL) throws -> URL {
        let payloadDir = stagingDir.appendingPathComponent("Payload", isDirectory: true)
        try FileManager.default.createDirectory(at: payloadDir, withIntermediateDirectories: true)

        // Prefer the deterministic in-process extractor; only fall back to an
        // on-device unzip binary if Swift extraction fails (unzip isn't
        // present on stock iOS and /var/jb binaries can behave oddly under
        // posix_spawn with an empty environment).
        do {
            try extractPayloadWithSwiftZip(ipaURL: ipaURL, into: stagingDir)
        } catch {
            guard let unzip = try? unzipPath() else { throw error }
            var fileCoordError: NSError?
            var coordError: Error?
            let coordinator = NSFileCoordinator(filePresenter: nil)
            coordinator.coordinate(readingItemAt: ipaURL, options: .withoutChanges, error: &fileCoordError) { readableURL in
                do {
                    let exitStatus = try runUnzip(unzipPath: unzip, archivePath: readableURL.path, destinationDir: stagingDir.path)
                    if exitStatus != 0 {
                        coordError = NSError(
                            domain: "TrollStoreInstaller",
                            code: Int(exitStatus),
                            userInfo: [NSLocalizedDescriptionKey: "unzip exited with status \(exitStatus)"]
                        )
                    }
                } catch {
                    coordError = error
                }
            }

            if let fileCoordError { throw fileCoordError }
            if let coordError { throw coordError }
        }

        let contents = try FileManager.default.contentsOfDirectory(
            at: payloadDir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        guard let appURL = contents.first(where: { $0.pathExtension == "app" }) else {
            throw NSError(
                domain: "TrollStoreInstaller",
                code: -10,
                userInfo: [NSLocalizedDescriptionKey: "No .app bundle found in Payload/"]
            )
        }
        return appURL
    }

    /// TrollStore containers don't always have a writable tmp/, so try each
    /// standard app directory until one accepts the staging folder.
    nonisolated private static func makeStagingDirectory(fileManager fm: FileManager) throws -> URL {
        var candidates: [URL] = [fm.temporaryDirectory]
        for domain: FileManager.SearchPathDirectory in [
            .cachesDirectory, .applicationSupportDirectory, .documentDirectory
        ] {
            if let url = fm.urls(for: domain, in: .userDomainMask).first {
                candidates.append(url)
            }
        }
        candidates.append(URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("tmp", isDirectory: true))

        var lastError: Error = NSError(
            domain: "TrollStoreInstaller",
            code: -9,
            userInfo: [NSLocalizedDescriptionKey: "No writable staging directory found"]
        )
        for base in candidates {
            let dir = base.appendingPathComponent("TrollStoreInstall_\(UUID().uuidString)", isDirectory: true)
            do {
                try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                return dir
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    /// /usr/bin/unzip doesn't exist on stock iOS — only on jailbroken devices
    /// (procursus lands in /var/jb on palera1n/Dopamine/rootless). Probe the
    /// known locations and fail with a clear message when none is present.
    nonisolated private static func unzipPath() throws -> String {
        let candidates = [
            "/usr/bin/unzip",
            "/bin/unzip",
            "/usr/local/bin/unzip",
            "/var/jb/usr/bin/unzip",
            "/var/jb/bin/unzip",
            "/opt/bin/unzip"
        ]
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            return path
        }
        throw NSError(
            domain: "TrollStoreInstaller",
            code: -11,
            userInfo: [NSLocalizedDescriptionKey: "No unzip binary found on this device (checked /usr/bin, /bin, /var/jb, /opt). Install via Filza or a package manager that provides unzip."]
        )
    }

    /// Primary extractor: walks the central directory via ZipReader and
    /// writes every Payload/<App>.app/** entry to stagingDir preserving the
    /// archive's relative paths, so extractAppBundle finds the .app under
    /// Payload/ exactly as the unzip path would produce. The archive is
    /// memory-mapped rather than heap-loaded where possible. All files get
    /// 0755 since ZIP external attributes aren't exposed by ZipReader.Entry —
    /// harmless for resources, required for binaries.
    nonisolated private static func extractPayloadWithSwiftZip(ipaURL: URL, into stagingDir: URL) throws {
        let archiveData = try Data(contentsOf: ipaURL, options: [.mappedIfSafe])
        let entries = try ZipReader.listEntries(in: archiveData)

        var appPrefix: String?
        for entry in entries {
            let parts = entry.path.split(separator: "/", omittingEmptySubsequences: true)
            guard parts.count >= 3, parts[0] == "Payload", parts[1].hasSuffix(".app") else { continue }
            appPrefix = "Payload/\(parts[1])/"
            break
        }
        guard let prefix = appPrefix else {
            throw NSError(
                domain: "TrollStoreInstaller",
                code: -10,
                userInfo: [NSLocalizedDescriptionKey: "No .app bundle found in Payload/"]
            )
        }

        let fm = FileManager.default
        for entry in entries where entry.path.hasPrefix(prefix) {
            guard !entry.path.hasSuffix("/") else { continue }
            let dest = stagingDir.appendingPathComponent(entry.path)
            try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
            let fileData = try ZipReader.extract(entry: entry, from: archiveData)
            try fileData.write(to: dest, options: .atomic)
            try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dest.path)
        }
    }

    nonisolated private static func runUnzip(unzipPath: String, archivePath: String, destinationDir: String) throws -> Int32 {
        let args = ["unzip", "-q", archivePath, "-d", destinationDir]

        var cArgs: [UnsafeMutablePointer<CChar>?] = args.map { strdup($0) }
        cArgs.append(nil)
        defer {
            for ptr in cArgs where ptr != nil {
                free(ptr)
            }
        }

        var pid: pid_t = 0
        var emptyEnv: [UnsafeMutablePointer<CChar>?] = [nil]
        let spawnStatus = unzipPath.withCString { pathC in
            posix_spawn(&pid, pathC, nil, nil, &cArgs, &emptyEnv)
        }
        guard spawnStatus == 0 else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(spawnStatus),
                userInfo: [NSLocalizedDescriptionKey: "posix_spawn failed for unzip"]
            )
        }

        var waitStatus: Int32 = 0
        while waitpid(pid, &waitStatus, 0) < 0 {
            if errno != EINTR {
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(errno),
                    userInfo: [NSLocalizedDescriptionKey: "waitpid failed for unzip"]
                )
            }
        }

        if (waitStatus & 0x7f) == 0 {
            return (waitStatus >> 8) & 0xff
        }
        return -1
    }
}

/// Holds the Swift closure so the C callback can reach it.
private final class CallbackBox: @unchecked Sendable {
    nonisolated private static let lock = NSLock()
    nonisolated(unsafe) private static var current: CallbackBox?

    nonisolated static func setCurrent(_ box: CallbackBox?) {
        lock.lock()
        current = box
        lock.unlock()
    }

    nonisolated static func withCurrent(_ body: (CallbackBox?) -> Void) {
        lock.lock()
        let box = current
        lock.unlock()
        body(box)
    }

    nonisolated let handler: @Sendable (Int32, String?) -> Void

    /// Dedupes repeated (pct, msg) deliveries so AFC progress floods don't
    /// each spawn a main-actor hop.
    nonisolated private let stateLock = NSLock()
    nonisolated(unsafe) private var lastPct: Int32 = -1
    nonisolated(unsafe) private var lastMsg: String?
    nonisolated(unsafe) private var hasDelivered = false

    nonisolated init(_ handler: @Sendable @escaping (Int32, String?) -> Void) {
        self.handler = handler
    }

    nonisolated func deliver(_ pct: Int32, _ msg: String?) {
        stateLock.lock()
        let isDuplicate = hasDelivered && pct == lastPct && msg == lastMsg
        if !isDuplicate {
            hasDelivered = true
            lastPct = pct
            lastMsg = msg
        }
        stateLock.unlock()
        if !isDuplicate {
            handler(pct, msg)
        }
    }
}

// MARK: - C declarations (generated header is preferred; this is a fallback)

@_silgen_name("install_encrypted_ipa")
nonisolated func install_encrypted_ipa(
    _ pairing_path: UnsafePointer<CChar>?,
    _ ipa_path: UnsafePointer<CChar>?,
    _ progress_cb: (@convention(c) (Int32, UnsafePointer<CChar>?) -> Void)?
) -> Int32

@_silgen_name("check_installed_app")
nonisolated func check_installed_app(
    _ pairing_path: UnsafePointer<CChar>?,
    _ bundle_id: UnsafePointer<CChar>?
) -> UnsafeMutablePointer<CChar>?

@_silgen_name("free_c_string")
nonisolated func free_c_string(_ ptr: UnsafeMutablePointer<CChar>?)
