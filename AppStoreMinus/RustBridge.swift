import Foundation

struct InstalledAppStatus: Sendable {
    let installed: Bool
    let short_version: String
    let build_version: String
}

extension InstalledAppStatus: nonisolated Decodable {}

/// Thin Swift wrapper around the Rust C-ABI.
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

    /// Query `installation_proxy` over remote pairing / RSD for `bundleId`.
    /// Returns `nil` if the tunnel/pairing isn't reachable or decoding fails.
    nonisolated static func checkInstalledApp(
        pairingPath: String,
        bundleId: String
    ) -> InstalledAppStatus? {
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
