import SwiftUI
import UniformTypeIdentifiers
import UIKit
internal import Combine

// MARK: - Pairing classification

enum PairingKind {
    case none
    case remote
    case lockdown

    var statusText: String {
        switch self {
        case .none: return "No remote pairing file"
        case .remote: return "Remote pairing file loaded"
        case .lockdown: return "Lockdown pairing unsupported"
        }
    }

    var statusIcon: String {
        switch self {
        case .none: return "xmark.seal"
        case .remote: return "checkmark.seal.fill"
        case .lockdown: return "xmark.seal.fill"
        }
    }

    var statusColor: Color {
        switch self {
        case .none: return .secondary
        case .remote: return .green
        case .lockdown: return .red
        }
    }

    var allowsInstall: Bool { self == .remote }
}

/// Classify a pairing plist as remote (iOS 17.4+) or legacy lockdown.
private func classifyPairingFile(at url: URL) -> PairingKind {
    guard let data = try? Data(contentsOf: url),
          let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)
    else {
        return .none
    }

    let dict: [String: Any]
    if let d = plist as? [String: Any] {
        dict = d
    } else {
        return .none
    }

    let keys = Set(dict.keys.map { $0.lowercased() })

    // Legacy lockdown markers
    let lockdownMarkers: Set<String> = [
        "hostcertificate", "rootcertificate",
        "hostprivatekey", "rootprivatekey",
        "escrowbag", "wifimacaddress", "systembuid", "hostid"
    ]
    // Remote pairing markers (RpPairing / modern tunnel)
    let remoteMarkers: Set<String> = [
        "private_key", "public_key", "identifier", "alt_irk",
        "privatekey", "publickey", "altirk"
    ]

    let hasLockdown = !lockdownMarkers.isDisjoint(with: keys)
    let hasRemote = !remoteMarkers.isDisjoint(with: keys)

    if hasRemote && !hasLockdown { return .remote }
    if hasLockdown { return .lockdown }
    return hasRemote ? .remote : .lockdown
}

// MARK: - Document picker

private enum ActiveImporter: String, Identifiable {
    case pairing
    case ipa

    var id: Self { self }

    private static func appendUnique(_ type: UTType?, to list: inout [UTType]) {
        guard let type, !list.contains(type) else { return }
        list.append(type)
    }

    var contentTypes: [UTType] {
        switch self {
        case .pairing:
            // Restrict to pairing/plist types; avoid .data/.item so unrelated files stay greyed out.
            var types: [UTType] = []
            Self.appendUnique(UTType(filenameExtension: "mobiledevicepairing"), to: &types)
            Self.appendUnique(UTType(filenameExtension: "plist"), to: &types)
            Self.appendUnique(.propertyList, to: &types)
            Self.appendUnique(.xmlPropertyList, to: &types)
            return types
        case .ipa:
            // Strict IPA types only; avoid .data fallback which would un-grey all files.
            var types: [UTType] = []
            Self.appendUnique(UTType(filenameExtension: "ipa"), to: &types)
            Self.appendUnique(UTType("com.apple.itunes.ipa"), to: &types)
            return types.isEmpty ? [.archive] : types
        }
    }
}

private struct DocumentPickerRepresentable: UIViewControllerRepresentable {
    let contentTypes: [UTType]
    let onLog: (String) -> Void
    let onComplete: (Result<[URL], Error>) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        onLog("Creating UIDocumentPickerViewController (\(contentTypes.map(\.identifier).joined(separator: ", ")))")
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: contentTypes, asCopy: false)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(onLog: onLog, onComplete: onComplete)
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let onLog: (String) -> Void
        private let onComplete: (Result<[URL], Error>) -> Void

        init(onLog: @escaping (String) -> Void, onComplete: @escaping (Result<[URL], Error>) -> Void) {
            self.onLog = onLog
            self.onComplete = onComplete
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            onLog("Delegate didPickDocumentsAt count=\(urls.count)")
            onComplete(.success(urls))
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onLog("Delegate documentPickerWasCancelled")
            onComplete(.failure(CancellationError()))
        }
    }
}

// MARK: - Main view

struct ContentView: View {
    @StateObject private var vm = InstallViewModel()
    @State private var activeImporter: ActiveImporter?

    var body: some View {
        Group {
            if #available(iOS 16, *) {
                NavigationStack {
                    mainContent
                }
            } else {
                NavigationView {
                    mainContent
                }
                .navigationViewStyle(.stack)
            }
        }
        .sheet(item: $activeImporter) { importer in
            DocumentPickerRepresentable(
                contentTypes: importer.contentTypes,
                onLog: { msg in
                    Task { @MainActor in
                        vm.logEvent(msg)
                    }
                },
                onComplete: { result in
                    Task { @MainActor in
                        vm.logEvent("Picker completed for \(importer.rawValue)")
                        switch importer {
                        case .pairing:
                            vm.handlePairingImport(result)
                        case .ipa:
                            vm.handleIpaImport(result)
                        }
                    }
                }
            )
        }
    }

    @ViewBuilder
    private var mainContent: some View {
        VStack(spacing: 20) {
            // Pairing status
            HStack {
                Image(systemName: vm.pairingKind.statusIcon)
                    .foregroundStyle(vm.pairingKind.statusColor)
                Text(vm.pairingKind.statusText)
                    .font(.subheadline)
                Spacer()
                Button {
                    vm.logEvent("Tap pairing -> presenting sheet")
                    activeImporter = .pairing
                } label: {
                    Image(systemName: "plus")
                }
                .buttonStyle(.bordered)
                .accessibilityLabel("Import pairing file")
            }
            .padding(.horizontal)

            // VPN reminder
            Label(
                "LocalDevVPN (or SideStore VPN) must be active before installing.",
                systemImage: "network"
            )
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(.horizontal)
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, alignment: .leading)

            Divider()

            // IPA selection
            Button {
                vm.logEvent("Tap ipa -> presenting sheet")
                activeImporter = .ipa
            } label: {
                Label(
                    vm.ipaURL.map { $0.lastPathComponent } ?? "Select .ipa File",
                    systemImage: "doc.badge.plus"
                )
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .padding(.horizontal)

            // Install button
            Button {
                Task { await vm.install() }
            } label: {
                if vm.isInstalling {
                    ProgressView()
                        .frame(maxWidth: .infinity)
                } else {
                    Text("Install IPA")
                        .frame(maxWidth: .infinity)
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(!vm.canInstall || vm.isInstalling)
            .padding(.horizontal)

            // Progress
            if vm.isInstalling || vm.progress > 0 {
                ProgressView(value: Double(vm.progress), total: 100)
                    .padding(.horizontal)
                Text("\(vm.progress)%")
                    .font(.caption.monospacedDigit())
            }

            // Log
            ScrollView {
                Text(vm.log)
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .frame(maxHeight: 220)
            .padding(8)
            .background(.regularMaterial)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .padding(.horizontal)

            Spacer()
        }
        .padding(.vertical)
        .navigationTitle("AppStore--")
    }
}

// MARK: - View model

@MainActor
final class InstallViewModel: ObservableObject {
    @Published var pairingKind: PairingKind = .none
    @Published var ipaURL: URL?
    @Published var isInstalling = false
    @Published var progress: Int32 = 0
    @Published var log = "Ready.\n"

    private var pairingURL: URL?
    private var hasActiveIpaSecurityScope = false

    var canInstall: Bool {
        pairingKind.allowsInstall && ipaURL != nil
    }

    init() {
        if let url = Self.persistedPairingURL(), FileManager.default.fileExists(atPath: url.path) {
            pairingURL = url
            pairingKind = classifyPairingFile(at: url)
            appendLog("Loaded saved pairing file: \(url.path) → \(pairingKind.statusText)")
        } else {
            appendLog("No saved pairing file on launch.")
        }
    }

    func logEvent(_ line: String) {
        appendLog("[LOG] \(line)")
    }

    func handlePairingImport(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            logEvent("Pairing URLs count: \(urls.count)")
            for (idx, u) in urls.enumerated() {
                logEvent("  [\(idx)] name=\(u.lastPathComponent) scheme=\(u.scheme ?? "nil") path=\(u.path)")
            }
            guard let src = urls.first else {
                logEvent("Pairing urls.first is nil")
                return
            }
            do {
                let dest = try Self.copyToAppSupport(src, name: "device.mobiledevicepairing") { [weak self] msg in
                    Task { @MainActor in self?.logEvent(msg) }
                }
                pairingURL = dest
                pairingKind = classifyPairingFile(at: dest)
                appendLog("Pairing file imported → \(pairingKind.statusText)")
            } catch {
                let nsErr = error as NSError
                appendLog("Failed to import pairing: \(nsErr.localizedDescription) (domain=\(nsErr.domain) code=\(nsErr.code))")
            }
        case .failure(let err):
            let nsErr = err as NSError
            appendLog("Pairing import failed/cancelled: \(nsErr.localizedDescription) (domain=\(nsErr.domain) code=\(nsErr.code))")
        }
    }

    func handleIpaImport(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            logEvent("IPA URLs count: \(urls.count)")
            for (idx, u) in urls.enumerated() {
                logEvent("  [\(idx)] name=\(u.lastPathComponent) scheme=\(u.scheme ?? "nil") path=\(u.path)")
            }
            guard let src = urls.first else {
                logEvent("IPA urls.first is nil")
                return
            }
            guard src.pathExtension.lowercased() == "ipa" else {
                appendLog("Rejected non-IPA file: \(src.lastPathComponent)")
                return
            }

            clearSelectedIpa()

            let scoped = src.startAccessingSecurityScopedResource()
            hasActiveIpaSecurityScope = scoped
            logEvent("IPA startAccessingSecurityScopedResource -> \(scoped)")

            guard Self.isReadableFile(at: src) else {
                appendLog("Selected IPA is not readable; clearing selection: \(src.lastPathComponent)")
                clearSelectedIpa()
                return
            }

            ipaURL = src
            appendLog("Selected IPA: \(src.lastPathComponent)")
        case .failure(let err):
            let nsErr = err as NSError
            appendLog("IPA import failed/cancelled: \(nsErr.localizedDescription) (domain=\(nsErr.domain) code=\(nsErr.code))")
        }
    }

    func install() async {
        guard pairingKind.allowsInstall, let pairing = pairingURL, let ipa = ipaURL else {
            logEvent("Install guard failed: kind=\(pairingKind), pairing=\(pairingURL?.path ?? "nil"), ipa=\(ipaURL?.path ?? "nil")")
            return
        }

        // Re-verify readability before starting the install
        if !Self.isReadableFile(at: ipa) {
            appendLog("IPA is no longer accessible (\(ipa.lastPathComponent)); clearing selection.")
            clearSelectedIpa()
            return
        }

        isInstalling = true
        progress = 0
        appendLog("Starting install…")

        let pairingPath = pairing.path
        let ipaPath = ipa.path
        logEvent("pairingPath=\(pairingPath)")
        logEvent("ipaPath=\(ipaPath)")

        let viewModel = self

        let code: Int32 = await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let result = RustBridge.install(
                    pairingPath: pairingPath,
                    ipaPath: ipaPath
                ) { pct, msg in
                    Task { @MainActor in
                        viewModel.progress = pct
                        if let msg, !msg.isEmpty {
                            viewModel.appendLog(msg)
                        }
                    }
                }
                cont.resume(returning: result)
            }
        }

        isInstalling = false
        if code == 0 {
            appendLog("Success.")
        } else {
            appendLog("Failed with code \(code).")
            // If opening/reading the IPA failed (code -20) or the file is no longer readable, clear the stale IPA
            if code == -20 || !Self.isReadableFile(at: ipa) {
                appendLog("Clearing stale IPA selection: \(ipa.lastPathComponent)")
                clearSelectedIpa()
            }
        }
    }

    func clearSelectedIpa() {
        if hasActiveIpaSecurityScope, let current = ipaURL {
            current.stopAccessingSecurityScopedResource()
            hasActiveIpaSecurityScope = false
            logEvent("IPA stopAccessingSecurityScopedResource called")
        }
        ipaURL = nil
    }

    private static func isReadableFile(at url: URL) -> Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path), fm.isReadableFile(atPath: url.path) else {
            return false
        }
        // Probe opening a 1-byte handle to catch EPERM / os error 1 before handing off to Rust
        if let handle = try? FileHandle(forReadingFrom: url) {
            try? handle.close()
            return true
        }
        return false
    }

    private func appendLog(_ line: String) {
        log += line + "\n"
    }

    private static func appSupportDir() throws -> URL {
        let fm = FileManager.default
        let url = try fm.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let dir = url.appendingPathComponent("AppStoreMinus", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private static func persistedPairingURL() -> URL? {
        try? appSupportDir().appendingPathComponent("device.mobiledevicepairing")
    }

    private static func copyToAppSupport(
        _ src: URL,
        name: String,
        log: (String) -> Void
    ) throws -> URL {
        let dest = try appSupportDir().appendingPathComponent(name)
        log("copyToAppSupport dest=\(dest.path)")
        let fm = FileManager.default
        if fm.fileExists(atPath: dest.path) {
            log("Removing existing file at dest")
            try fm.removeItem(at: dest)
        }
        let scoped = src.startAccessingSecurityScopedResource()
        log("startAccessingSecurityScopedResource -> \(scoped)")
        defer {
            if scoped {
                src.stopAccessingSecurityScopedResource()
                log("stopAccessingSecurityScopedResource called")
            }
        }
        log("src fileExists before copy -> \(fm.fileExists(atPath: src.path))")
        try fm.copyItem(at: src, to: dest)
        log("copyItem succeeded")
        return dest
    }
}
