import SwiftUI
import UniformTypeIdentifiers
import UIKit
import Network
import zlib
import CryptoKit
internal import Combine

// MARK: - IPA Metadata & Parser

enum FairPlayStatus: Sendable {
    case encrypted
    case decrypted
    case unknown

    nonisolated var displayLabel: String {
        switch self {
        case .encrypted: return "FairPlay Encrypted"
        case .decrypted: return "Decrypted / Unencrypted"
        case .unknown: return "Unknown"
        }
    }

    nonisolated init(displayLabel: String) {
        switch displayLabel {
        case "FairPlay Encrypted": self = .encrypted
        case "Decrypted / Unencrypted": self = .decrypted
        default: self = .unknown
        }
    }
}

extension FairPlayStatus: nonisolated Equatable {}

struct IPAMetadata: @unchecked Sendable {
    let appName: String
    let bundleIdentifier: String
    let version: String
    let buildNumber: String
    let minimumOSVersion: String
    let executableName: String?
    let compatibility: String
    let fileSizeBytes: Int64
    let fairPlayStatus: FairPlayStatus
    let icon: UIImage?

    var formattedFileSize: String {
        ByteCountFormatter.string(fromByteCount: fileSizeBytes, countStyle: .file)
    }

    var formattedVersion: String {
        if buildNumber.isEmpty || buildNumber == version {
            return version
        }
        return "\(version) (\(buildNumber))"
    }

    var formattedDetailVersion: String {
        if buildNumber.isEmpty || buildNumber == version {
            return version
        }
        return "\(version) (Build \(buildNumber))"
    }

    var formattedMinOS: String {
        minimumOSVersion.isEmpty ? "Unknown" : "iOS \(minimumOSVersion)+"
    }

    var detailCompatibility: String {
        switch compatibility {
        case "iPhone & iPad":
            return "Universal (iPhone & iPad)"
        default:
            return compatibility
        }
    }
}

// MARK: - Library Models

struct LibraryAppItem: Identifiable, Codable, Equatable, Sendable {
    let id: UUID
    let appName: String
    let bundleIdentifier: String
    let version: String
    let buildNumber: String
    let minimumOSVersion: String
    let compatibility: String
    let fileSizeBytes: Int64
    let fairPlayLabel: String
    let storedFileName: String
    let iconFileName: String?
    let importedAt: Date
    var sha256: String? = nil

    var formattedFileSize: String {
        ByteCountFormatter.string(fromByteCount: fileSizeBytes, countStyle: .file)
    }

    var formattedVersion: String {
        if buildNumber.isEmpty || buildNumber == version {
            return version
        }
        return "\(version) (\(buildNumber))"
    }

    var formattedDetailVersion: String {
        if buildNumber.isEmpty || buildNumber == version {
            return version
        }
        return "\(version) (Build \(buildNumber))"
    }

    var formattedMinOS: String {
        minimumOSVersion.isEmpty ? "Unknown" : "iOS \(minimumOSVersion)+"
    }

    var formattedImportedDate: String {
        let now = Date()
        let seconds = now.timeIntervalSince(importedAt)
        if seconds < 7 * 86_400 {
            let relative = RelativeDateTimeFormatter()
            relative.unitsStyle = .full
            return "Imported \(relative.localizedString(for: importedAt, relativeTo: now))"
        } else {
            let df = DateFormatter()
            df.dateStyle = .medium
            df.timeStyle = .none
            return "Imported \(df.string(from: importedAt))"
        }
    }
}

struct LibraryAppGroup: Identifiable, Equatable {
    let bundleIdentifier: String
    let versions: [LibraryAppItem] // sorted newest first

    var id: String { bundleIdentifier }
    var latest: LibraryAppItem { versions[0] }
}

enum LibrarySortCategory: String, CaseIterable, Identifiable {
    case date
    case size
    case name

    var id: Self { self }

    var title: String {
        switch self {
        case .date: return "Date"
        case .size: return "Size"
        case .name: return "Name"
        }
    }
}

private struct SelectedLibraryApp: Identifiable, Equatable {
    let bundleIdentifier: String
    var id: String { bundleIdentifier }
}

private struct PendingGroupDelete: Identifiable {
    let bundleIdentifier: String
    let appName: String
    let versionCount: Int
    var id: String { bundleIdentifier }
}

enum IPAParserError: LocalizedError {
    case unreadableFile
    case invalidZip
    case infoPlistNotFound
    case invalidPlist

    var errorDescription: String? {
        switch self {
        case .unreadableFile: return "Could not read the selected .ipa file."
        case .invalidZip: return "File is not a valid ZIP/.ipa archive."
        case .infoPlistNotFound: return "Payload/*.app/Info.plist was not found in the .ipa."
        case .invalidPlist: return "Failed to parse Info.plist."
        }
    }
}

enum IPAParser {
    nonisolated static func parse(ipaURL: URL, alreadyScoped: Bool = false) throws -> IPAMetadata {
        let didStartAccess = alreadyScoped ? false : ipaURL.startAccessingSecurityScopedResource()
        defer {
            if didStartAccess {
                ipaURL.stopAccessingSecurityScopedResource()
            }
        }

        let fileSize: Int64 = {
            let values = try? ipaURL.resourceValues(forKeys: [.fileSizeKey])
            return Int64(values?.fileSize ?? 0)
        }()

        let archiveData: Data
        do {
            archiveData = try Data(contentsOf: ipaURL, options: [.mappedIfSafe])
        } catch {
            throw IPAParserError.unreadableFile
        }

        let entries = try ZipReader.listEntries(in: archiveData)

        // Find Payload/<Something>.app/Info.plist
        guard let infoEntry = entries.first(where: { entry in
            let parts = entry.path.split(separator: "/")
            return parts.count == 3 &&
                   parts[0] == "Payload" &&
                   parts[1].hasSuffix(".app") &&
                   parts[2] == "Info.plist"
        }) else {
            throw IPAParserError.infoPlistNotFound
        }

        let appPrefix: String = {
            let parts = infoEntry.path.split(separator: "/")
            return "\(parts[0])/\(parts[1])/"
        }()

        let plistData = try ZipReader.extract(entry: infoEntry, from: archiveData)
        guard let plist = try PropertyListSerialization.propertyList(
            from: plistData,
            options: [],
            format: nil
        ) as? [String: Any] else {
            throw IPAParserError.invalidPlist
        }

        let executableName = plist["CFBundleExecutable"] as? String
        let rawDisplayName = (plist["CFBundleDisplayName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let rawBundleName = (plist["CFBundleName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let appName = [rawDisplayName, rawBundleName, executableName]
            .compactMap { $0 }
            .first(where: { !$0.isEmpty }) ?? ipaURL.deletingPathExtension().lastPathComponent

        let bundleIdentifier = plist["CFBundleIdentifier"] as? String ?? "Unknown"
        let version = plist["CFBundleShortVersionString"] as? String ?? ""
        let buildNumber = plist["CFBundleVersion"] as? String ?? ""
        let minimumOSVersion = plist["MinimumOSVersion"] as? String ?? ""
        let compatibility = formatCompatibility(deviceFamilies: plist["UIDeviceFamily"] as? [Int])

        let fairPlayStatus: FairPlayStatus = {
            guard let exec = executableName, !exec.isEmpty else { return .unknown }
            let execPath = "\(appPrefix)\(exec)"
            guard let execEntry = entries.first(where: { $0.path == execPath }),
                  let execData = try? ZipReader.extract(entry: execEntry, from: archiveData)
            else {
                return .unknown
            }
            return FairPlayInspector.inspectExecutable(data: execData)
        }()

        let icon = extractIcon(
            from: plist,
            appPrefix: appPrefix,
            entries: entries,
            archiveData: archiveData
        )

        return IPAMetadata(
            appName: appName,
            bundleIdentifier: bundleIdentifier,
            version: version.isEmpty ? "—" : version,
            buildNumber: buildNumber,
            minimumOSVersion: minimumOSVersion,
            executableName: executableName,
            compatibility: compatibility,
            fileSizeBytes: fileSize,
            fairPlayStatus: fairPlayStatus,
            icon: icon
        )
    }

    nonisolated private static func formatCompatibility(deviceFamilies: [Int]?) -> String {
        let set = Set(deviceFamilies ?? [])
        if set.contains(1) && set.contains(2) {
            return "iPhone & iPad"
        } else if set.contains(2) {
            return "iPad"
        } else if set.contains(1) {
            return "iPhone"
        }
        return "iOS"
    }

    nonisolated private static func extractIcon(
        from plist: [String: Any],
        appPrefix: String,
        entries: [ZipReader.Entry],
        archiveData: Data
    ) -> UIImage? {
        var candidatePrefixes: [String] = []

        for iconKey in ["CFBundleIcons", "CFBundleIcons~ipad"] {
            if let iconsDict = plist[iconKey] as? [String: Any],
               let primaryIcon = iconsDict["CFBundlePrimaryIcon"] as? [String: Any],
               let files = primaryIcon["CFBundleIconFiles"] as? [String] {
                candidatePrefixes.append(contentsOf: files)
            }
        }

        if let legacyIcon = plist["CFBundleIconFile"] as? String {
            candidatePrefixes.append(legacyIcon)
        }

        let appEntries = entries.filter { $0.path.hasPrefix(appPrefix) }
        var matchedEntries: [ZipReader.Entry] = []

        for prefix in candidatePrefixes {
            let cleanPrefix = prefix.replacingOccurrences(of: ".png", with: "")
            let matches = appEntries.filter { entry in
                let fileName = String(entry.path.dropFirst(appPrefix.count))
                return fileName == cleanPrefix ||
                       fileName == "\(cleanPrefix).png" ||
                       fileName.hasPrefix("\(cleanPrefix)@") ||
                       fileName.hasPrefix("\(cleanPrefix)-")
            }
            matchedEntries.append(contentsOf: matches)
        }

        let sortedCandidates = matchedEntries.sorted { lhs, rhs in
            scaleScore(for: lhs.path) > scaleScore(for: rhs.path)
        }

        for candidate in sortedCandidates {
            if let data = try? ZipReader.extract(entry: candidate, from: archiveData),
               let image = UIImage(data: data) {
                return image
            }
        }

        return nil
    }

    nonisolated private static func scaleScore(for path: String) -> Int {
        if path.contains("@3x") { return 300 }
        if path.contains("@2x") { return 200 }
        if path.contains("60x60") || path.contains("76x76") || path.contains("83.5x83.5") { return 150 }
        return 100
    }
}

private enum FairPlayInspector {
    // Mach-O magic constants
    nonisolated private static let mhMagic32: UInt32 = 0xFEEDFACE
    nonisolated private static let mhCigam32: UInt32 = 0xCEFAEDFE
    nonisolated private static let mhMagic64: UInt32 = 0xFEEDFACF
    nonisolated private static let mhCigam64: UInt32 = 0xCFFAEDFE

    // Fat binary magic constants
    nonisolated private static let fatMagic32: UInt32 = 0xCAFEBABE
    nonisolated private static let fatCigam32: UInt32 = 0xBEBAFECA
    nonisolated private static let fatMagic64: UInt32 = 0xCAFEBABF
    nonisolated private static let fatCigam64: UInt32 = 0xBFBAFECA

    // Load command IDs
    nonisolated private static let lcEncryptionInfo32: UInt32 = 0x21
    nonisolated private static let lcEncryptionInfo64: UInt32 = 0x2C

    nonisolated static func inspectExecutable(data: Data) -> FairPlayStatus {
        guard data.count >= 4 else { return .unknown }

        let rawMagic = data.readUInt32BE(at: 0)
        switch rawMagic {
        case fatMagic32, fatCigam32:
            return inspectFat32(data: data, bigEndian: rawMagic == fatMagic32)
        case fatMagic64, fatCigam64:
            return inspectFat64(data: data, bigEndian: rawMagic == fatMagic64)
        default:
            return inspectThinMachO(data: data, offset: 0)
        }
    }

    nonisolated private static func inspectFat32(data: Data, bigEndian: Bool) -> FairPlayStatus {
        guard data.count >= 8 else { return .unknown }
        let archCount = Int(readUInt32(data, at: 4, swap: bigEndian))
        let archSize = 20
        guard archCount > 0, archCount <= 64, 8 + archCount * archSize <= data.count else { return .unknown }

        var sawDecrypted = false
        for i in 0..<archCount {
            let base = 8 + i * archSize
            let sliceOffset = Int(readUInt32(data, at: base + 8, swap: bigEndian))
            let sliceSize = Int(readUInt32(data, at: base + 12, swap: bigEndian))
            guard sliceSize > 0, sliceOffset <= data.count - sliceSize else { continue }

            let status = inspectThinMachO(data: data, offset: sliceOffset, end: sliceOffset + sliceSize)
            if status == .encrypted {
                return .encrypted
            } else if status == .decrypted {
                sawDecrypted = true
            }
        }
        return sawDecrypted ? .decrypted : .unknown
    }

    nonisolated private static func inspectFat64(data: Data, bigEndian: Bool) -> FairPlayStatus {
        guard data.count >= 8 else { return .unknown }
        let archCount = Int(readUInt32(data, at: 4, swap: bigEndian))
        let archSize = 32
        guard archCount > 0, archCount <= 64, 8 + archCount * archSize <= data.count else { return .unknown }

        var sawDecrypted = false
        for i in 0..<archCount {
            let base = 8 + i * archSize
            let sliceOffset = readUInt64(data, at: base + 8, swap: bigEndian)
            let sliceSize = readUInt64(data, at: base + 16, swap: bigEndian)
            guard sliceOffset <= UInt64(data.count),
                  sliceSize > 0,
                  sliceSize <= UInt64(data.count) - sliceOffset
            else { continue }

            let status = inspectThinMachO(data: data, offset: Int(sliceOffset), end: Int(sliceOffset + sliceSize))
            if status == .encrypted {
                return .encrypted
            } else if status == .decrypted {
                sawDecrypted = true
            }
        }
        return sawDecrypted ? .decrypted : .unknown
    }

    nonisolated private static func inspectThinMachO(data: Data, offset: Int, end: Int? = nil) -> FairPlayStatus {
        let limit = min(end ?? data.count, data.count)
        guard offset >= 0, offset + 28 <= limit else { return .unknown }

        let magic = data.readUInt32LE(at: offset)
        let ncmds: Int
        let headerSize: Int

        switch magic {
        case mhMagic32, mhCigam32:
            let swap = (magic == mhCigam32)
            ncmds = Int(readUInt32(data, at: offset + 16, swap: swap))
            headerSize = 28
        case mhMagic64, mhCigam64:
            let swap = (magic == mhCigam64)
            ncmds = Int(readUInt32(data, at: offset + 16, swap: swap))
            headerSize = 32
        default:
            return .unknown
        }

        let swap = (magic == mhCigam32 || magic == mhCigam64)
        var cursor = offset + headerSize

        for _ in 0..<ncmds {
            guard cursor + 8 <= limit else { break }
            let cmd = readUInt32(data, at: cursor, swap: swap)
            let cmdSize = Int(readUInt32(data, at: cursor + 4, swap: swap))
            guard cmdSize >= 8, cursor + cmdSize <= limit else { break }

            if cmd == lcEncryptionInfo32 || cmd == lcEncryptionInfo64 {
                if cmdSize >= 20, cursor + 20 <= limit {
                    let cryptId = readUInt32(data, at: cursor + 16, swap: swap)
                    return cryptId != 0 ? .encrypted : .decrypted
                }
            }

            cursor += cmdSize
        }

        return .decrypted
    }

    nonisolated private static func readUInt32(_ data: Data, at offset: Int, swap: Bool) -> UInt32 {
        let val = data.readUInt32LE(at: offset)
        return swap ? val.byteSwapped : val
    }

    nonisolated private static func readUInt64(_ data: Data, at offset: Int, swap: Bool) -> UInt64 {
        var val: UInt64 = 0
        for i in 0..<8 {
            val |= UInt64(data[offset + i]) << (i * 8)
        }
        return swap ? val.byteSwapped : val
    }
}

enum ZipReader {
    struct Entry {
        let path: String
        let compressionMethod: UInt16
        let compressedSize: UInt32
        let uncompressedSize: UInt32
        let localHeaderOffset: UInt32
    }

    nonisolated static func listEntries(in data: Data) throws -> [Entry] {
        let eocdSig: UInt32 = 0x06054b50
        let minSearchStart = max(0, data.count - 65557)
        var eocdOffset: Int? = nil

        if data.count >= 22 {
            var idx = data.count - 22
            while idx >= minSearchStart {
                if data.readUInt32LE(at: idx) == eocdSig {
                    eocdOffset = idx
                    break
                }
                idx -= 1
            }
        }

        guard let eocd = eocdOffset else {
            throw IPAParserError.invalidZip
        }

        let entryCount = Int(data.readUInt16LE(at: eocd + 10))
        let centralDirOffset = Int(data.readUInt32LE(at: eocd + 16))

        var entries: [Entry] = []
        entries.reserveCapacity(entryCount)

        var cursor = centralDirOffset
        let cdSig: UInt32 = 0x02014b50

        for _ in 0..<entryCount {
            guard cursor + 46 <= data.count, data.readUInt32LE(at: cursor) == cdSig else {
                throw IPAParserError.invalidZip
            }
            let method = data.readUInt16LE(at: cursor + 10)
            let compSize = data.readUInt32LE(at: cursor + 20)
            let uncompSize = data.readUInt32LE(at: cursor + 24)
            let nameLen = Int(data.readUInt16LE(at: cursor + 28))
            let extraLen = Int(data.readUInt16LE(at: cursor + 30))
            let commentLen = Int(data.readUInt16LE(at: cursor + 32))
            let localOffset = data.readUInt32LE(at: cursor + 42)

            let nameStart = cursor + 46
            let nameEnd = nameStart + nameLen
            guard nameEnd <= data.count else { throw IPAParserError.invalidZip }

            let nameData = data.subdata(in: nameStart..<nameEnd)
            let path = String(data: nameData, encoding: .utf8) ?? String(decoding: nameData, as: UTF8.self)

            entries.append(Entry(
                path: path,
                compressionMethod: method,
                compressedSize: compSize,
                uncompressedSize: uncompSize,
                localHeaderOffset: localOffset
            ))

            cursor = nameEnd + extraLen + commentLen
        }

        return entries
    }

    nonisolated static func extract(entry: Entry, from data: Data) throws -> Data {
        let lhOffset = Int(entry.localHeaderOffset)
        let lhSig: UInt32 = 0x04034b50
        guard lhOffset + 30 <= data.count, data.readUInt32LE(at: lhOffset) == lhSig else {
            throw IPAParserError.invalidZip
        }

        let nameLen = Int(data.readUInt16LE(at: lhOffset + 26))
        let extraLen = Int(data.readUInt16LE(at: lhOffset + 28))
        let payloadStart = lhOffset + 30 + nameLen + extraLen
        let payloadEnd = payloadStart + Int(entry.compressedSize)
        guard payloadEnd <= data.count else { throw IPAParserError.invalidZip }

        let rawSlice = data.subdata(in: payloadStart..<payloadEnd)

        switch entry.compressionMethod {
        case 0:
            return rawSlice
        case 8:
            return try inflateRawDeflate(rawSlice, expectedSize: Int(entry.uncompressedSize))
        default:
            throw IPAParserError.invalidZip
        }
    }

    nonisolated private static func inflateRawDeflate(_ input: Data, expectedSize: Int) throws -> Data {
        var stream = z_stream()
        guard inflateInit2_(&stream, -15, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            throw IPAParserError.invalidZip
        }
        defer { inflateEnd(&stream) }

        var output = Data(capacity: max(expectedSize, 1024))
        let chunkSize = 16384
        var buffer = [UInt8](repeating: 0, count: chunkSize)

        try input.withUnsafeBytes { (rawBuf: UnsafeRawBufferPointer) in
            guard let baseAddr = rawBuf.baseAddress?.assumingMemoryBound(to: Bytef.self) else {
                throw IPAParserError.invalidZip
            }
            stream.next_in = UnsafeMutablePointer(mutating: baseAddr)
            stream.avail_in = uInt(input.count)

            var status: Int32 = Z_OK
            while status != Z_STREAM_END {
                status = buffer.withUnsafeMutableBufferPointer { outBuf in
                    stream.next_out = outBuf.baseAddress
                    stream.avail_out = uInt(chunkSize)
                    return inflate(&stream, Z_NO_FLUSH)
                }

                if status != Z_OK && status != Z_STREAM_END {
                    throw IPAParserError.invalidZip
                }

                let produced = chunkSize - Int(stream.avail_out)
                if produced > 0 {
                    output.append(buffer, count: produced)
                }
            }
        }

        return output
    }
}

private extension Data {
    nonisolated func readUInt16LE(at offset: Int) -> UInt16 {
        UInt16(self[offset]) | (UInt16(self[offset + 1]) << 8)
    }

    nonisolated func readUInt32LE(at offset: Int) -> UInt32 {
        UInt32(self[offset]) |
        (UInt32(self[offset + 1]) << 8) |
        (UInt32(self[offset + 2]) << 16) |
        (UInt32(self[offset + 3]) << 24)
    }

    nonisolated func readUInt32BE(at offset: Int) -> UInt32 {
        (UInt32(self[offset]) << 24) |
        (UInt32(self[offset + 1]) << 16) |
        (UInt32(self[offset + 2]) << 8) |
        UInt32(self[offset + 3])
    }
}

// MARK: - App Store Catalog Lookup (Delisted / Decrypted Detection)

enum CatalogBadge: Equatable {
    case delisted
    case decrypted

    var title: String {
        switch self {
        case .delisted: return "Delisted"
        case .decrypted: return "Decrypted"
        }
    }

    var foregroundColor: Color {
        switch self {
        case .delisted: return .pink
        case .decrypted: return .teal
        }
    }
}

private struct ITunesLookupResponse: Sendable {
    let resultCount: Int
}

extension ITunesLookupResponse: nonisolated Decodable {}

enum AppStoreCatalogClient {
    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 3.5
        config.timeoutIntervalForResource = 10.0
        config.waitsForConnectivity = false
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config)
    }()

    /// Queries the App Store lookup endpoint for `bundleId`.
    /// Returns `true` if not found in catalog (`resultCount == 0`), `false` if listed,
    /// or `nil` if offline, timed out, or unreachable after retries.
    nonisolated static func isMissingFromCatalog(
        bundleId: String,
        maxRetries: Int = 2
    ) async -> Bool? {
        guard !bundleId.isEmpty,
              bundleId != "Unknown",
              var components = URLComponents(string: "https://itunes.apple.com/lookup")
        else {
            return nil
        }

        components.queryItems = [
            URLQueryItem(name: "bundleId", value: bundleId)
        ]

        guard let url = components.url else { return nil }

        for attempt in 0...maxRetries {
            if Task.isCancelled { return nil }

            do {
                let (data, response) = try await session.data(from: url)
                guard let http = response as? HTTPURLResponse else { continue }

                if (200..<300).contains(http.statusCode) {
                    let decoded = try JSONDecoder().decode(ITunesLookupResponse.self, from: data)
                    return decoded.resultCount == 0
                }

                // Do not retry client errors other than 429 rate-limit
                if (400..<500).contains(http.statusCode) && http.statusCode != 429 {
                    return nil
                }
            } catch is CancellationError {
                return nil
            } catch {
                // Retry on transient network errors
            }

            if attempt < maxRetries {
                let backoffNs = UInt64(400_000_000 * (attempt + 1))
                try? await Task.sleep(nanoseconds: backoffNs)
            }
        }

        return nil
    }
}

// MARK: - App Preview Card & Detail Sheet

private struct CatalogBadgePill: View {
    let badge: CatalogBadge

    var body: some View {
        Text(badge.title)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(badge.foregroundColor)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(badge.foregroundColor.opacity(0.14))
            .clipShape(Capsule())
    }
}

private struct ExpandableStatusPill: View {
    let systemImage: String
    let tintColor: Color
    let text: String
    let isExpanded: Bool
    var iconSize: CGFloat = 14
    var iconFont: Font = .caption2
    var textFont: Font = .caption.weight(.medium)
    var horizontalPaddingCollapsed: CGFloat = 6
    var horizontalPaddingExpanded: CGFloat = 8
    var verticalPadding: CGFloat = 4
    var expandedSpacing: CGFloat = 6

    @State private var measuredWidth: CGFloat = 0

    var body: some View {
        HStack(spacing: isExpanded ? expandedSpacing : 0) {
            Image(systemName: systemImage)
                .font(iconFont)
                .foregroundStyle(tintColor)
                .frame(width: iconSize, height: iconSize)

            ZStack(alignment: .leading) {
                Text(text)
                    .font(textFont)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .opacity(isExpanded ? 1 : 0)
            }
            .frame(width: isExpanded ? measuredWidth : 0, alignment: .leading)
            .clipped()
        }
        .padding(.horizontal, isExpanded ? horizontalPaddingExpanded : horizontalPaddingCollapsed)
        .padding(.vertical, verticalPadding)
        .background(
            Text(text)
                .font(textFont)
                .lineLimit(1)
                .fixedSize()
                .hidden()
                .background(
                    GeometryReader { geo in
                        Color.clear
                            .onAppear { measuredWidth = geo.size.width }
                            .onChange(of: text) { _ in measuredWidth = geo.size.width }
                    }
                )
        )
        .clipShape(Capsule())
    }
}

private struct LibraryAppRow: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    let item: LibraryAppItem
    let versionCount: Int
    let icon: UIImage?
    let installedVersionText: String?
    var catalogBadge: CatalogBadge? = nil
    let installAction: InstallAction
    let isChecking: Bool
    let isInstalling: Bool
    let isInstalled: Bool
    let canInstall: Bool
    let onTapRow: () -> Void
    let onInstall: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            HStack(spacing: 12) {
                Group {
                    if let icon {
                        Image(uiImage: icon)
                            .resizable()
                            .scaledToFill()
                    } else {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(Color.secondary.opacity(0.2))
                            .overlay(
                                Text(String(item.appName.prefix(1)).uppercased())
                                    .font(.headline)
                                    .foregroundStyle(.secondary)
                            )
                    }
                }
                .frame(width: 48, height: 48)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(item.appName)
                            .font(.headline)
                            .lineLimit(1)

                        if horizontalSizeClass != .compact, let catalogBadge {
                            CatalogBadgePill(badge: catalogBadge)
                        }
                    }

                    Text(item.bundleIdentifier)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    Text("\(item.formattedFileSize) • \(item.formattedMinOS)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    Text(versionCount > 1
                         ? "\(versionCount) versions available"
                         : "v\(item.formattedVersion)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    if let installedVersionText {
                        Text("Installed: \(installedVersionText)")
                            .font(.caption2)
                            .foregroundStyle(.blue)
                            .lineLimit(1)
                    }

                    if horizontalSizeClass == .compact, let catalogBadge {
                        CatalogBadgePill(badge: catalogBadge)
                    }
                }

                Spacer(minLength: 4)
            }
            .contentShape(Rectangle())
            .onTapGesture(perform: onTapRow)

            Button(action: onInstall) {
                if isInstalling || isChecking {
                    ProgressView()
                        .controlSize(.small)
                        .frame(minWidth: 64)
                } else if isInstalled {
                    Text("Installed")
                        .font(.subheadline.weight(.semibold))
                } else {
                    Text(installAction.buttonTitle)
                        .font(.subheadline.weight(.semibold))
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(isInstalled ? .green : .accentColor)
            .disabled(!canInstall || isInstalling || isChecking || isInstalled)
        }
        .padding(.vertical, 4)
    }
}

private struct IPAPreviewCard: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    let metadata: IPAMetadata
    let installedVersionText: String?
    let catalogBadge: CatalogBadge?
    let installAction: InstallAction
    let isCheckingInstalled: Bool
    let isInstalling: Bool
    let isInstalled: Bool
    let canInstall: Bool
    let onTapCard: () -> Void
    let onInstall: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            HStack(spacing: 12) {
                Group {
                    if let icon = metadata.icon {
                        Image(uiImage: icon)
                            .resizable()
                            .scaledToFill()
                    } else {
                        RoundedRectangle(cornerRadius: 13, style: .continuous)
                            .fill(Color.secondary.opacity(0.2))
                            .overlay(
                                Text(String(metadata.appName.prefix(1)).uppercased())
                                    .font(.headline)
                                    .foregroundStyle(.secondary)
                            )
                    }
                }
                .frame(width: 56, height: 56)
                .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(metadata.appName)
                            .font(.headline)
                            .lineLimit(1)

                        if horizontalSizeClass != .compact, let catalogBadge {
                            CatalogBadgePill(badge: catalogBadge)
                        }
                    }

                    Text(metadata.bundleIdentifier)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    Text("v\(metadata.version) • \(metadata.formattedMinOS) • \(metadata.formattedFileSize)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    if let installedVersionText {
                        Text("Installed on device: \(installedVersionText)")
                            .font(.caption2)
                            .foregroundStyle(.blue)
                            .lineLimit(1)
                    }

                    if horizontalSizeClass == .compact, let catalogBadge {
                        CatalogBadgePill(badge: catalogBadge)
                    }
                }
                Spacer(minLength: 4)
            }
            .contentShape(Rectangle())
            .onTapGesture(perform: onTapCard)

            Button(action: onInstall) {
                if isInstalling || isCheckingInstalled {
                    ProgressView()
                        .controlSize(.small)
                        .frame(minWidth: 64)
                } else if isInstalled {
                    Text("Installed")
                        .font(.subheadline.weight(.semibold))
                } else {
                    Text(installAction.buttonTitle)
                        .font(.subheadline.weight(.semibold))
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(isInstalled ? .green : .accentColor)
            .disabled(!canInstall || isInstalling || isCheckingInstalled || isInstalled)
        }
        .padding(12)
        .background(Color(.secondarySystemBackground))
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}

private enum DetailSheetTab: String, CaseIterable, Identifiable {
    case overview
    case versions

    var id: Self { self }
}

private struct IPADetailSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var selectedTab: DetailSheetTab = .overview
    @State private var pendingDeleteVersion: LibraryAppItem?
    @State private var isDeleteVersionAlertPresented = false

    let metadata: IPAMetadata
    let sourceFileName: String
    let installedVersionText: String?
    let catalogBadge: CatalogBadge?
    let installAction: InstallAction
    let isCheckingInstalled: Bool
    let isInstalling: Bool
    let isInstalled: Bool
    let progress: Int32
    let canInstall: Bool
    let onInstall: () -> Void

    // Optional Library Versions tab support (populated only when opened from Apps tab)
    var libraryVersions: [LibraryAppItem] = []
    var libraryInstallActions: [UUID: InstallAction] = [:]
    var libraryCheckingIds: Set<UUID> = []
    var libraryInstallingId: UUID? = nil
    var libraryInstalledIds: Set<UUID> = []
    var libraryInstallProgress: Int32 = 0
    var canInstallVersion: ((LibraryAppItem) -> Bool)? = nil
    var onInstallVersion: ((LibraryAppItem) -> Void)? = nil
    var onDeleteVersion: ((LibraryAppItem) -> Void)? = nil
    var onExportVersion: ((LibraryAppItem) -> Void)? = nil

    var body: some View {
        Group {
            if #available(iOS 16, *) {
                NavigationStack {
                    sheetContent
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            if #available(iOS 17.5, *) {
                                ToolbarItem(placement: .topBarTrailing) {
                                    closeButton
                                }
                            } else {
                                ToolbarItem(placement: .navigationBarTrailing) {
                                    closeButton
                                }
                            }
                        }
                }
            } else {
                NavigationView {
                    sheetContent
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .navigationBarTrailing) {
                                closeButton
                            }
                        }
                }
                .navigationViewStyle(.stack)
            }
        }
        .alert(
            pendingDeleteVersion.map { "Delete v\($0.formattedVersion)?" } ?? "",
            isPresented: $isDeleteVersionAlertPresented,
            presenting: pendingDeleteVersion
        ) { item in
            Button("Cancel", role: .cancel) {
                pendingDeleteVersion = nil
            }
            Button("Delete", role: .destructive) {
                onDeleteVersion?(item)
                pendingDeleteVersion = nil
            }
        } message: { item in
            Text("Remove this imported version of \(item.appName) from your local library?")
        }
    }

    @ViewBuilder
    private var closeButton: some View {
        if #available(iOS 26, *) {
            Button(role: .close) {
                dismiss()
            }
        } else {
            Button(role: .cancel) {
                dismiss()
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle(.secondary)
            }
            .accessibilityLabel("Close")
        }
    }

    private var sheetContent: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center, spacing: 16) {
                    Group {
                        if let icon = metadata.icon {
                            Image(uiImage: icon)
                                .resizable()
                                .scaledToFill()
                        } else {
                            RoundedRectangle(cornerRadius: 18, style: .continuous)
                                .fill(Color.secondary.opacity(0.2))
                                .overlay(
                                    Text(String(metadata.appName.prefix(1)).uppercased())
                                        .font(.title2.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                )
                        }
                    }
                    .frame(width: 82, height: 82)
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))

                    VStack(alignment: .leading, spacing: 6) {
                        Text(metadata.appName)
                            .font(.title2.weight(.bold))
                            .lineLimit(2)

                        Text(selectedTab == .versions
                             ? metadata.bundleIdentifier
                             : "v\(metadata.version) • \(metadata.bundleIdentifier)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)

                        HStack(spacing: 6) {
                            Text(metadata.compatibility == "iPhone & iPad" ? "Universal" : metadata.compatibility)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color(.tertiarySystemFill))
                                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))

                            if let catalogBadge {
                                CatalogBadgePill(badge: catalogBadge)
                            }
                        }
                    }

                    Spacer(minLength: 0)
                }

                if !libraryVersions.isEmpty {
                    Picker("Section", selection: $selectedTab) {
                        Text("Overview").tag(DetailSheetTab.overview)
                        Text("Versions (\(libraryVersions.count))").tag(DetailSheetTab.versions)
                    }
                    .pickerStyle(.segmented)
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 4)

            if !libraryVersions.isEmpty {
                TabView(selection: $selectedTab) {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 20) {
                            overviewContent
                        }
                        .padding(.horizontal, 20)
                        .padding(.bottom, 20)
                    }
                    .tag(DetailSheetTab.overview)

                    ScrollView {
                        VStack(alignment: .leading, spacing: 20) {
                            versionsContent
                        }
                        .padding(.horizontal, 20)
                        .padding(.bottom, 20)
                    }
                    .tag(DetailSheetTab.versions)
                }
                .tabViewStyle(.page(indexDisplayMode: .never))
                .animation(.snappy(duration: 0.25), value: selectedTab)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        overviewContent
                    }
                    .padding(.horizontal, 20)
                    .padding(.bottom, 20)
                }
            }
        }
        .background(Color(.systemGroupedBackground))
    }

    @ViewBuilder
    private var overviewContent: some View {
        VStack(spacing: 8) {
            Button(action: onInstall) {
                if isInstalling || isCheckingInstalled {
                    HStack(spacing: 8) {
                        ProgressView()
                            .tint(.white)
                        Text(isCheckingInstalled ? "Checking…" : "\(progress)%")
                            .font(.headline)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                } else if isInstalled {
                    Text("Installed")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                } else {
                    Text(installAction.buttonTitle)
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(isInstalled ? .green : .accentColor)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .disabled(!canInstall || isInstalling || isCheckingInstalled || isInstalled)

            if isInstalling {
                ProgressView(value: Double(progress), total: 100)
            }
        }

        if let installedVersionText {
            HStack {
                Text("Installed on Device")
                    .font(.subheadline.weight(.medium))
                Spacer()
                Text(installedVersionText)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .background(Color(.secondarySystemBackground))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        }

        VStack(alignment: .leading, spacing: 8) {
            Text("INFORMATION")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)

            VStack(spacing: 0) {
                DetailInfoRow(label: "Bundle Identifier", value: metadata.bundleIdentifier)
                Divider().padding(.leading, 14)
                DetailInfoRow(label: "Version", value: metadata.formattedDetailVersion)
                Divider().padding(.leading, 14)
                DetailInfoRow(label: "Minimum OS", value: metadata.formattedMinOS)
                Divider().padding(.leading, 14)
                DetailInfoRow(label: "Compatibility", value: metadata.detailCompatibility)
                Divider().padding(.leading, 14)
                DetailInfoRow(label: "File Size", value: metadata.formattedFileSize)
                Divider().padding(.leading, 14)
                DetailInfoRow(label: "Binary Encryption", value: metadata.fairPlayStatus.displayLabel)
                if let exec = metadata.executableName, !exec.isEmpty {
                    Divider().padding(.leading, 14)
                    DetailInfoRow(label: "Executable", value: exec)
                }
                Divider().padding(.leading, 14)
                DetailInfoRow(label: "Target Path", value: "PublicStaging/temp_restore.ipa")
            }
            .background(Color(.secondarySystemBackground))
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        }

        if installAction == .downgrade {
            Text("Notice: iOS supports in-place downgrades without uninstalling, preserving your data. However, data schema compatibility is not guaranteed across different app versions.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        }

        if !sourceFileName.isEmpty {
            Text("Extracted from \(sourceFileName)")
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
        }
    }

    @ViewBuilder
    private var versionsContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("IMPORTED VERSIONS")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(libraryVersions.count) \(libraryVersions.count == 1 ? "version" : "versions") available")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 4)

            VStack(spacing: 0) {
                ForEach(Array(libraryVersions.enumerated()), id: \.element.id) { index, versionItem in
                    let isLatest = (index == 0)
                    let itemAction = libraryInstallActions[versionItem.id] ?? .install
                    let itemChecking = libraryCheckingIds.contains(versionItem.id)
                    let itemInstalling = libraryInstallingId == versionItem.id
                    let itemInstalled = libraryInstalledIds.contains(versionItem.id)
                    let itemCanInstall = canInstallVersion?(versionItem) ?? false

                    VStack(spacing: 8) {
                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(spacing: 6) {
                                        Text("v\(versionItem.version)")
                                            .font(.headline.weight(.semibold))
                                            .foregroundStyle(.primary)

                                        if !versionItem.buildNumber.isEmpty && versionItem.buildNumber != versionItem.version {
                                            Text("(\(versionItem.buildNumber))")
                                                .font(.subheadline)
                                                .foregroundStyle(.secondary)
                                        }

                                        if isLatest {
                                            Text("LATEST")
                                                .font(.caption2.weight(.bold))
                                                .foregroundStyle(.green)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Color.green.opacity(0.14))
                                                .clipShape(Capsule())
                                        }
                                    }

                                    Text("\(versionItem.formattedFileSize) • \(versionItem.formattedMinOS)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)

                                    Text(versionItem.formattedImportedDate)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }

                                Spacer(minLength: 4)

                                Button {
                                    onInstallVersion?(versionItem)
                                } label: {
                                    if itemInstalling || itemChecking {
                                        ProgressView()
                                            .controlSize(.small)
                                            .frame(minWidth: 58)
                                    } else if itemInstalled {
                                        Text("Installed")
                                            .font(.subheadline.weight(.semibold))
                                    } else {
                                        Text(itemAction.buttonTitle)
                                            .font(.subheadline.weight(.semibold))
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(itemInstalled ? .green : .accentColor)
                                .clipShape(Capsule())
                                .disabled(!itemCanInstall || itemInstalling || itemChecking || itemInstalled)
                            }

                            if itemInstalling {
                                ProgressView(value: Double(libraryInstallProgress), total: 100)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .contentShape(Rectangle())
                        .contextMenu {
                            if let onExportVersion {
                                Button {
                                    onExportVersion(versionItem)
                                } label: {
                                    Label("Export IPA", systemImage: "square.and.arrow.up")
                                }
                            }

                            if onDeleteVersion != nil {
                                Button(role: .destructive) {
                                    pendingDeleteVersion = versionItem
                                    isDeleteVersionAlertPresented = true
                                } label: {
                                    Label("Delete Version", systemImage: "trash")
                                }
                            }
                        }

                    if index < libraryVersions.count - 1 {
                        Divider().padding(.leading, 14)
                    }
                }
            }
            .background(Color(.secondarySystemBackground))
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        }

        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "info.circle")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .padding(.top, 1)

            Text("**Notice:** Installing an older version will perform an in-place downgrade without data loss. Ensure database compatibility.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(.secondarySystemBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

        Text("Files stored locally in Application Support/AppStoreMinus/Library/")
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 4)
    }
}

private struct DetailInfoRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.primary)

            Spacer(minLength: 8)

            Text(value)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing)
                .lineLimit(2)
                .textSelection(.enabled)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }
}

// MARK: - Install Action & Version Comparison

enum InstallAction: Equatable {
    case install
    case update
    case downgrade
    case reinstall

    var buttonTitle: String {
        switch self {
        case .install: return "Install"
        case .update: return "Update"
        case .downgrade: return "Downgrade"
        case .reinstall: return "Reinstall"
        }
    }
}

private nonisolated func compareDottedVersions(_ lhs: String, _ rhs: String) -> ComparisonResult {
    let lParts = lhs.split(separator: ".").map { Int($0) ?? 0 }
    let rParts = rhs.split(separator: ".").map { Int($0) ?? 0 }
    let count = max(lParts.count, rParts.count)

    for i in 0..<count {
        let lVal = i < lParts.count ? lParts[i] : 0
        let rVal = i < rParts.count ? rParts[i] : 0
        if lVal < rVal { return .orderedAscending }
        if lVal > rVal { return .orderedDescending }
    }
    return .orderedSame
}

private func isLibraryItemNewer(_ lhs: LibraryAppItem, than rhs: LibraryAppItem) -> Bool {
    let verCmp = compareDottedVersions(lhs.version, rhs.version)
    if verCmp != .orderedSame {
        return verCmp == .orderedDescending
    }
    if !lhs.buildNumber.isEmpty && !rhs.buildNumber.isEmpty {
        let buildCmp = compareDottedVersions(lhs.buildNumber, rhs.buildNumber)
        if buildCmp != .orderedSame {
            return buildCmp == .orderedDescending
        }
    }
    return lhs.importedAt > rhs.importedAt
}

private nonisolated func resolveInstallAction(
    ipaVersion: String,
    ipaBuild: String,
    installed: InstalledAppStatus?
) -> InstallAction {
    guard let installed, installed.installed else { return .install }

    let verCmp = compareDottedVersions(ipaVersion, installed.short_version)
    if verCmp == .orderedDescending { return .update }
    if verCmp == .orderedAscending { return .downgrade }

    if !ipaBuild.isEmpty && !installed.build_version.isEmpty {
        let buildCmp = compareDottedVersions(ipaBuild, installed.build_version)
        if buildCmp == .orderedDescending { return .update }
        if buildCmp == .orderedAscending { return .downgrade }
    }

    return .reinstall
}

private nonisolated func matchesInstalledVersion(
    itemVersion: String,
    itemBuild: String,
    status: InstalledAppStatus?
) -> Bool {
    guard let status, status.installed, !status.short_version.isEmpty else {
        return false
    }
    if status.short_version != itemVersion {
        return false
    }
    if !itemBuild.isEmpty && !status.build_version.isEmpty {
        return status.build_version == itemBuild
    }
    return true
}

// MARK: - TrollStore / TrollStore Lite Runtime Detection

enum TrollStoreEnvironment {
    static let isActive: Bool = {
        let bundleParentURL = Bundle.main.bundleURL.deletingLastPathComponent()
        let trollStoreMarker = bundleParentURL.appendingPathComponent("_TrollStore").path
        let trollStoreLiteMarker = bundleParentURL.appendingPathComponent("_TrollStoreLite").path
        let fm = FileManager.default
        if fm.fileExists(atPath: trollStoreMarker) || fm.fileExists(atPath: trollStoreLiteMarker) {
            return true
        }
        return hasNoSandboxEntitlement()
    }()

    private static func hasNoSandboxEntitlement() -> Bool {
        typealias SecTaskCreateFromSelfFn = @convention(c) (CFAllocator?) -> AnyObject?
        typealias SecTaskCopyValueForEntitlementFn = @convention(c) (AnyObject, CFString, UnsafeMutablePointer<Unmanaged<CFError>?>?) -> CFTypeRef?

        guard let handle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY),
              let createSym = dlsym(handle, "SecTaskCreateFromSelf"),
              let copySym = dlsym(handle, "SecTaskCopyValueForEntitlement")
        else {
            return false
        }

        let createFromSelf = unsafeBitCast(createSym, to: SecTaskCreateFromSelfFn.self)
        let copyValueForEntitlement = unsafeBitCast(copySym, to: SecTaskCopyValueForEntitlementFn.self)

        guard let task = createFromSelf(nil),
              let value = copyValueForEntitlement(task, "com.apple.private.security.no-sandbox" as CFString, nil)
        else {
            return false
        }

        if CFGetTypeID(value) == CFBooleanGetTypeID() {
            return CFBooleanGetValue((value as! CFBoolean))
        }
        return true
    }
}

// MARK: - Pairing classification

enum PairingKind: Equatable {
    case none
    case remote
    case lockdown
    case trollstore

    var statusText: String {
        switch self {
        case .none: return "No Pairing"
        case .remote: return "Remote Pairing"
        case .lockdown: return "Lockdown Pairing"
        case .trollstore: return "TrollStore"
        }
    }

    var statusIcon: String {
        switch self {
        case .none: return "plus.diamond"
        case .remote: return "checkmark.seal.fill"
        case .lockdown: return "xmark.seal.fill"
        case .trollstore: return "checkmark.seal.fill"
        }
    }

    var statusColor: Color {
        switch self {
        case .none: return .accentColor
        case .remote: return .green
        case .lockdown: return .red
        case .trollstore: return .green
        }
    }

    var allowsInstall: Bool { self == .remote || self == .trollstore }
}

/// Classify a pairing plist as remote (iOS 17.4+) or legacy lockdown.
private func classifyPairingFile(at url: URL) -> PairingKind {
    guard let data = try? Data(contentsOf: url),
          let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)
    else {
        return .none
    }

    guard let dict = plist as? [String: Any] else {
        return .none
    }

    let keys = Set(dict.keys.map { $0.lowercased() })

    let lockdownMarkers: Set<String> = [
        "hostcertificate", "rootcertificate",
        "hostprivatekey", "rootprivatekey",
        "escrowbag", "wifimacaddress", "systembuid", "hostid"
    ]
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

// MARK: - VPN Tunnel Detection

enum VpnTunnelStatus: Equatable {
    case checking
    case active
    case inactive

    var shortText: String {
        switch self {
        case .checking: return "Checking"
        case .active: return "VPN On"
        case .inactive: return "VPN Off"
        }
    }

    var systemImage: String {
        switch self {
        case .checking: return "arrow.triangle.2.circlepath"
        case .active: return "circle.fill"
        case .inactive: return "exclamationmark.circle.fill"
        }
    }

    var tintColor: Color {
        switch self {
        case .checking: return .secondary
        case .active: return .green
        case .inactive: return .orange
        }
    }
}

private final class LockedFlag: @unchecked Sendable {
    nonisolated private final class State: @unchecked Sendable {
        nonisolated(unsafe) var value = false
        nonisolated init() {}
    }

    nonisolated private let lock = NSLock()
    nonisolated private let state = State()

    nonisolated init() {}

    nonisolated func trySet() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if state.value { return false }
        state.value = true
        return true
    }
}

enum VpnTunnelMonitor {
    nonisolated static func checkTunnelActive(
        host: String = "10.7.0.1",
        port: UInt16 = 49152,
        timeout: TimeInterval = 1.0
    ) async -> Bool {
        if await canConnect(host: host, port: port, timeout: timeout) {
            return true
        }
        return await hasVirtualOrOtherInterface(timeout: 0.35)
    }

    nonisolated private static func canConnect(
        host: String,
        port: UInt16,
        timeout: TimeInterval
    ) async -> Bool {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)

        return await withCheckedContinuation { cont in
            let flag = LockedFlag()
            let queue = DispatchQueue(label: "appstoreminus.vpn.tcp")

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if flag.trySet() {
                        connection.cancel()
                        cont.resume(returning: true)
                    }
                case .failed, .cancelled:
                    if flag.trySet() {
                        cont.resume(returning: false)
                    }
                default:
                    break
                }
            }

            connection.start(queue: queue)

            queue.asyncAfter(deadline: .now() + timeout) {
                if flag.trySet() {
                    connection.cancel()
                    cont.resume(returning: false)
                }
            }
        }
    }

    nonisolated private static func hasVirtualOrOtherInterface(timeout: TimeInterval) async -> Bool {
        let monitor = NWPathMonitor()

        return await withCheckedContinuation { cont in
            let flag = LockedFlag()
            let queue = DispatchQueue(label: "appstoreminus.vpn.path")

            monitor.pathUpdateHandler = { path in
                let active = path.status == .satisfied && path.usesInterfaceType(.other)
                if flag.trySet() {
                    monitor.cancel()
                    cont.resume(returning: active)
                }
            }

            monitor.start(queue: queue)

            queue.asyncAfter(deadline: .now() + timeout) {
                if flag.trySet() {
                    monitor.cancel()
                    cont.resume(returning: false)
                }
            }
        }
    }
}

// MARK: - Document picker

private enum ActiveImporter: String, Identifiable {
    case pairing
    case ipa
    case libraryIpa
    case libraryIpaMultiple
    case importAndSelectIpa

    var id: Self { self }

    private static func appendUnique(_ type: UTType?, to list: inout [UTType]) {
        guard let type, !list.contains(type) else { return }
        list.append(type)
    }

    var contentTypes: [UTType] {
        switch self {
        case .pairing:
            var types: [UTType] = []
            Self.appendUnique(UTType(filenameExtension: "mobiledevicepairing"), to: &types)
            Self.appendUnique(UTType(filenameExtension: "plist"), to: &types)
            Self.appendUnique(.propertyList, to: &types)
            Self.appendUnique(.xmlPropertyList, to: &types)
            return types
        case .ipa, .libraryIpa, .libraryIpaMultiple, .importAndSelectIpa:
            var types: [UTType] = []
            Self.appendUnique(UTType(filenameExtension: "ipa"), to: &types)
            Self.appendUnique(UTType("com.apple.itunes.ipa"), to: &types)
            Self.appendUnique(.data, to: &types)
            return types.isEmpty ? [.data] : types
        }
    }

    var allowsMultipleSelection: Bool {
        self == .libraryIpaMultiple
    }
}

private struct DocumentPickerRepresentable: UIViewControllerRepresentable {
    let contentTypes: [UTType]
    let allowsMultipleSelection: Bool
    let onLog: (String) -> Void
    let onComplete: (Result<[URL], Error>) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        onLog("Creating UIDocumentPickerViewController (\(contentTypes.map(\.identifier).joined(separator: ", "))) multi=\(allowsMultipleSelection)")
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: contentTypes, asCopy: false)
        picker.allowsMultipleSelection = allowsMultipleSelection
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

// MARK: - Library Export

private enum IPAHasher {
    nonisolated static func sha256Hex(forFileAt url: URL, chunkSize: Int = 1_048_576) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: chunkSize) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

struct PendingDuplicateImport: Identifiable {
    let id = UUID()
    let existingItem: LibraryAppItem
    let metadata: IPAMetadata
    let sha256: String
    let stagedIPAURL: URL
    let stageForInstall: Bool
}

private enum ScrollToTopHelper {
    static func scrollTabToTop(tag: AppTab, token: Int) {
        guard token > 0 else { return }
        DispatchQueue.main.async {
            guard let windowScene = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene })
                .first(where: { $0.activationState == .foregroundActive }),
                  let root = windowScene.keyWindow?.rootViewController,
                  let tabBarController = findTabBarController(from: root),
                  let selectedVC = tabBarController.selectedViewController
            else { return }

            let index: Int
            switch tag {
            case .install: index = 0
            case .apps: index = 1
            case .settings: index = 2
            }
            guard tabBarController.selectedIndex == index else { return }

            if let scrollView = findFirstScrollView(in: selectedVC.view) {
                let topOffset = CGPoint(x: 0, y: -scrollView.adjustedContentInset.top)
                scrollView.setContentOffset(topOffset, animated: true)
            }
        }
    }

    private static func findTabBarController(from vc: UIViewController) -> UITabBarController? {
        if let tab = vc as? UITabBarController { return tab }
        if let nav = vc as? UINavigationController, let top = nav.topViewController {
            return findTabBarController(from: top)
        }
        for child in vc.children {
            if let found = findTabBarController(from: child) { return found }
        }
        return vc.presentedViewController.flatMap { findTabBarController(from: $0) }
    }

    private static func findFirstScrollView(in view: UIView?) -> UIScrollView? {
        guard let view else { return nil }
        if let scroll = view as? UIScrollView { return scroll }
        for sub in view.subviews {
            if let found = findFirstScrollView(in: sub) { return found }
        }
        return nil
    }
}

private struct ExportShareItem: Identifiable {
    let id = UUID()
    let url: URL
    let cleanupDirectory: URL?
}

private struct ActivityViewRepresentable: UIViewControllerRepresentable {
    let activityItems: [Any]
    let onFinish: (() -> Void)?

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(
            activityItems: activityItems,
            applicationActivities: nil
        )
        controller.completionWithItemsHandler = { _, _, _, _ in
            onFinish?()
        }
        return controller
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

private enum LibraryExporter {
    static func sanitizeFileComponent(_ raw: String) -> String {
        let invalid = CharacterSet(charactersIn: "/\\?%*|\"<>:")
        let cleaned = raw.components(separatedBy: invalid).joined(separator: "_")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "App" : cleaned
    }

    static func ipaFileName(for item: LibraryAppItem) -> String {
        let app = sanitizeFileComponent(item.appName)
        let version = sanitizeFileComponent(item.version)
        return "\(app)_\(version).ipa"
    }

    /// Prepares either a single `.ipa` file or a `.zip` archive in a temporary directory.
    /// Caller should remove `cleanupDirectory` once the share sheet finishes.
    static func prepareExport(
        groups: [LibraryAppGroup],
        libraryDir: URL
    ) throws -> ExportShareItem {
        let fm = FileManager.default
        let stagingRoot = fm.temporaryDirectory
            .appendingPathComponent("AppStoreMinusExport_\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: stagingRoot, withIntermediateDirectories: true)

        func cleanupOnError() {
            try? fm.removeItem(at: stagingRoot)
        }

        do {
            // Case 1: Single app, single version -> <AppName>_<version>.ipa
            if groups.count == 1, groups[0].versions.count == 1 {
                let item = groups[0].versions[0]
                let src = libraryDir.appendingPathComponent(item.storedFileName)
                let dest = stagingRoot.appendingPathComponent(ipaFileName(for: item))
                try fm.copyItem(at: src, to: dest)
                return ExportShareItem(url: dest, cleanupDirectory: stagingRoot)
            }

            let payloadDir = stagingRoot.appendingPathComponent("PayloadExport", isDirectory: true)
            try fm.createDirectory(at: payloadDir, withIntermediateDirectories: true)

            let zipOutputURL: URL
            if groups.count == 1 {
                // Case 2: Single app, multiple versions -> <AppName>.zip
                let group = groups[0]
                let appFolderName = sanitizeFileComponent(group.latest.appName)
                let appFolder = payloadDir.appendingPathComponent(appFolderName, isDirectory: true)
                try fm.createDirectory(at: appFolder, withIntermediateDirectories: true)

                for item in group.versions {
                    let src = libraryDir.appendingPathComponent(item.storedFileName)
                    let dest = appFolder.appendingPathComponent(ipaFileName(for: item))
                    try fm.copyItem(at: src, to: dest)
                }

                zipOutputURL = stagingRoot.appendingPathComponent("\(appFolderName).zip")
            } else {
                // Case 3: Multiple apps -> IPA_Export.zip with each app in its own folder
                for group in groups {
                    let appFolderName = sanitizeFileComponent(group.latest.appName)
                    let appFolder = payloadDir.appendingPathComponent(appFolderName, isDirectory: true)
                    try fm.createDirectory(at: appFolder, withIntermediateDirectories: true)

                    for item in group.versions {
                        let src = libraryDir.appendingPathComponent(item.storedFileName)
                        let dest = appFolder.appendingPathComponent(ipaFileName(for: item))
                        try fm.copyItem(at: src, to: dest)
                    }
                }

                zipOutputURL = stagingRoot.appendingPathComponent("IPA_Export.zip")
            }

            let zippedURL = try zipDirectory(at: payloadDir, destinationZipURL: zipOutputURL)
            return ExportShareItem(url: zippedURL, cleanupDirectory: stagingRoot)
        } catch {
            cleanupOnError()
            throw error
        }
    }

    static func prepareSingleVersionExport(
        item: LibraryAppItem,
        libraryDir: URL
    ) throws -> ExportShareItem {
        let fm = FileManager.default
        let stagingRoot = fm.temporaryDirectory
            .appendingPathComponent("AppStoreMinusExport_\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: stagingRoot, withIntermediateDirectories: true)

        do {
            let src = libraryDir.appendingPathComponent(item.storedFileName)
            let dest = stagingRoot.appendingPathComponent(ipaFileName(for: item))
            try fm.copyItem(at: src, to: dest)
            return ExportShareItem(url: dest, cleanupDirectory: stagingRoot)
        } catch {
            try? fm.removeItem(at: stagingRoot)
            throw error
        }
    }

    private static func zipDirectory(at sourceDir: URL, destinationZipURL: URL) throws -> URL {
        let fm = FileManager.default
        var coordinatorError: NSError?
        var producedURL: URL?
        var copyError: Error?

        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(readingItemAt: sourceDir, options: .forUploading, error: &coordinatorError) { tempZipURL in
            do {
                if fm.fileExists(atPath: destinationZipURL.path) {
                    try fm.removeItem(at: destinationZipURL)
                }
                try fm.copyItem(at: tempZipURL, to: destinationZipURL)
                producedURL = destinationZipURL
            } catch {
                copyError = error
            }
        }

        if let coordinatorError { throw coordinatorError }
        if let copyError { throw copyError }
        guard let producedURL else {
            throw CocoaError(.fileWriteUnknown)
        }
        return producedURL
    }
}

// MARK: - Edit-Mode Tab Bar & Native UITableView Bridge (Two-Finger Pan-to-Select)

private struct TabBarHiddenController: UIViewControllerRepresentable {
    let isHidden: Bool

    func makeUIViewController(context: Context) -> UIViewController {
        UIViewController()
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {
        DispatchQueue.main.async {
            guard let tabBarController = uiViewController.tabBarController else { return }
            let tabBar = tabBarController.tabBar
            if tabBar.isHidden != isHidden {
                UIView.animate(withDuration: 0.22) {
                    tabBar.isHidden = isHidden
                    tabBar.alpha = isHidden ? 0 : 1
                }
                tabBarController.view.setNeedsLayout()
            }
        }
    }
}

private struct LibraryEditTableViewRepresentable: UIViewControllerRepresentable {
    let groups: [LibraryAppGroup]
    let pairingAllowsInstall: Bool
    let showLog: Bool
    let installLog: String
    let isInstallingAny: Bool
    @Binding var isEditing: Bool
    @Binding var selectedBundleIds: Set<String>
    @ObservedObject var vm: InstallViewModel

    let onClearLog: () -> Void

    func makeUIViewController(context: Context) -> LibraryEditTableViewController {
        let vc = LibraryEditTableViewController(style: .insetGrouped)
        vc.coordinator = context.coordinator
        return vc
    }

    func updateUIViewController(_ vc: LibraryEditTableViewController, context: Context) {
        context.coordinator.parent = self
        vc.apply(
            groups: groups,
            pairingAllowsInstall: pairingAllowsInstall,
            showLog: showLog,
            installLog: installLog,
            isInstallingAny: isInstallingAny,
            selectedBundleIds: selectedBundleIds
        )
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    final class Coordinator: NSObject, UITableViewDelegate {
        var parent: LibraryEditTableViewRepresentable

        init(parent: LibraryEditTableViewRepresentable) {
            self.parent = parent
        }

        func tableView(_ tableView: UITableView, shouldBeginMultipleSelectionInteractionAt indexPath: IndexPath) -> Bool {
            indexPath.section == 0 && indexPath.row < parent.groups.count
        }

        func tableView(_ tableView: UITableView, didBeginMultipleSelectionInteractionAt indexPath: IndexPath) {
            if !tableView.isEditing {
                tableView.setEditing(true, animated: true)
            }
        }

        func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
            guard indexPath.section == 0, indexPath.row < parent.groups.count else {
                tableView.deselectRow(at: indexPath, animated: false)
                return
            }
            parent.selectedBundleIds.insert(parent.groups[indexPath.row].bundleIdentifier)
        }

        func tableView(_ tableView: UITableView, didDeselectRowAt indexPath: IndexPath) {
            guard indexPath.section == 0, indexPath.row < parent.groups.count else { return }
            parent.selectedBundleIds.remove(parent.groups[indexPath.row].bundleIdentifier)
        }

        func makeHeaderView(for section: Int) -> UIView? {
            guard section == 0 else { return nil }
            let selectedCount = self.parent.selectedBundleIds.count
            let allBundleIds = Set(self.parent.groups.map(\.bundleIdentifier))
            let allSelected = !allBundleIds.isEmpty && allBundleIds.isSubset(of: self.parent.selectedBundleIds)

            let headerContent = HStack(spacing: 8) {
                Text("\(selectedCount) Selected")

                Spacer()

                Button {
                    if allSelected {
                        self.parent.selectedBundleIds.removeAll()
                    } else {
                        self.parent.selectedBundleIds = allBundleIds
                    }
                } label: {
                    Text(allSelected ? "Deselect All" : "Select All")
                        .font(.footnote.weight(.medium))
                        .foregroundStyle(Color.accentColor)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .overlay(
                            Capsule()
                                .strokeBorder(Color.accentColor.opacity(0.35), lineWidth: 1)
                        )
                        .clipShape(Capsule())
                        .frame(minHeight: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(allBundleIds.isEmpty)
                .accessibilityLabel(allSelected ? "Deselect all apps" : "Select all apps")

                Button {
                    self.parent.selectedBundleIds.removeAll()
                    self.parent.isEditing = false
                } label: {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.title3)
                        .imageScale(.large)
                        .foregroundStyle(Color.accentColor)
                        .frame(width: 44, height: 44, alignment: .trailing)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .padding(.trailing, -10)
                .accessibilityLabel("Done selecting apps")
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            .textCase(nil)

            let header = UITableViewHeaderFooterView()
            header.backgroundView = UIView()
            header.backgroundView?.backgroundColor = .clear
            if #available(iOS 16, *) {
                header.contentConfiguration = UIHostingConfiguration { headerContent }
                    .margins(.vertical, 6)
            } else {
                let host = UIHostingController(rootView: headerContent)
                host.view.backgroundColor = .clear
                host.view.translatesAutoresizingMaskIntoConstraints = false
                header.contentView.addSubview(host.view)
                NSLayoutConstraint.activate([
                    host.view.leadingAnchor.constraint(equalTo: header.contentView.leadingAnchor, constant: 16),
                    host.view.trailingAnchor.constraint(equalTo: header.contentView.trailingAnchor, constant: -16),
                    host.view.topAnchor.constraint(equalTo: header.contentView.topAnchor, constant: 6),
                    host.view.bottomAnchor.constraint(equalTo: header.contentView.bottomAnchor, constant: -6)
                ])
            }
            return header
        }

        func tableView(_ tableView: UITableView, viewForHeaderInSection section: Int) -> UIView? {
            makeHeaderView(for: section)
        }

        func tableView(_ tableView: UITableView, viewForFooterInSection section: Int) -> UIView? {
            guard section == 0, !parent.pairingAllowsInstall else { return nil }
            let footerView = Text("Import a Remote Pairing file in Settings to install apps from your library.")
                .font(.footnote)
                .foregroundStyle(.secondary)

            let footer = UITableViewHeaderFooterView()
            if #available(iOS 16, *) {
                footer.contentConfiguration = UIHostingConfiguration { footerView }
            } else {
                let host = UIHostingController(rootView: footerView)
                host.view.backgroundColor = .clear
                host.view.translatesAutoresizingMaskIntoConstraints = false
                footer.contentView.addSubview(host.view)
                NSLayoutConstraint.activate([
                    host.view.leadingAnchor.constraint(equalTo: footer.contentView.leadingAnchor, constant: 16),
                    host.view.trailingAnchor.constraint(equalTo: footer.contentView.trailingAnchor, constant: -16),
                    host.view.topAnchor.constraint(equalTo: footer.contentView.topAnchor, constant: 4),
                    host.view.bottomAnchor.constraint(equalTo: footer.contentView.bottomAnchor, constant: -4)
                ])
            }
            return footer
        }
    }
}

private enum LibraryTableSection: Int, Hashable, Sendable {
    case apps = 0
    case log = 1
}

private enum LibraryTableItem: Sendable {
    case app(String) // bundleIdentifier
    case log
}

extension LibraryTableItem: nonisolated Equatable {}
extension LibraryTableItem: nonisolated Hashable {}

private final class LibraryEditTableViewController: UITableViewController {
    weak var coordinator: LibraryEditTableViewRepresentable.Coordinator?

    private var dataSource: UITableViewDiffableDataSource<LibraryTableSection, LibraryTableItem>!
    private var currentGroups: [LibraryAppGroup] = []
    private var currentInstallLog: String = ""
    private var currentShowLog: Bool = false
    private var currentIsInstallingAny: Bool = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground
        tableView.backgroundColor = .systemGroupedBackground
        tableView.backgroundView = nil
        tableView.allowsMultipleSelectionDuringEditing = true
        tableView.setEditing(true, animated: false)
        tableView.contentInset.bottom = 72
        tableView.verticalScrollIndicatorInsets.bottom = 72
        tableView.delegate = coordinator
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "LibraryCell")

        dataSource = UITableViewDiffableDataSource<LibraryTableSection, LibraryTableItem>(tableView: tableView) {
            [weak self] (tableView: UITableView, indexPath: IndexPath, item: LibraryTableItem) -> UITableViewCell? in
            let cell = tableView.dequeueReusableCell(withIdentifier: "LibraryCell", for: indexPath)
            self?.configure(cell: cell, at: indexPath, for: item)
            return cell
        }
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        updateNavigationBarAppearance(isEditMode: true)
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        updateNavigationBarAppearance(isEditMode: false)
    }

    private func updateNavigationBarAppearance(isEditMode: Bool) {
        guard let navBar = navigationController?.navigationBar else { return }
        let scrollEdge = UINavigationBarAppearance()
        if isEditMode {
            scrollEdge.configureWithTransparentBackground()
        } else {
            scrollEdge.configureWithDefaultBackground()
        }
        navBar.scrollEdgeAppearance = scrollEdge
    }

    private func configure(cell: UITableViewCell, at indexPath: IndexPath, for item: LibraryTableItem) {
        guard let coordinator else { return }

        switch item {
        case .app(let bundleId):
            guard let group = currentGroups.first(where: { $0.bundleIdentifier == bundleId }),
                  let tableView = self.tableView
            else {
                return
            }
            let latest = group.latest
            let vm = coordinator.parent.vm

            let rowView = LibraryAppRow(
                item: latest,
                versionCount: group.versions.count,
                icon: vm.libraryIcon(for: latest),
                installedVersionText: vm.libraryInstalledVersionSummary(for: latest),
                catalogBadge: vm.libraryCatalogBadges[group.bundleIdentifier],
                installAction: vm.libraryInstallActions[latest.id] ?? .install,
                isChecking: vm.libraryCheckingIds.contains(latest.id),
                isInstalling: vm.libraryInstallingId == latest.id,
                isInstalled: vm.libraryInstalledIds.contains(latest.id),
                canInstall: false,
                onTapRow: {
                    let ip = tableView.indexPath(for: cell) ?? indexPath
                    if cell.isSelected {
                        tableView.deselectRow(at: ip, animated: true)
                        coordinator.parent.selectedBundleIds.remove(bundleId)
                    } else {
                        tableView.selectRow(at: ip, animated: true, scrollPosition: .none)
                        coordinator.parent.selectedBundleIds.insert(bundleId)
                    }
                },
                onInstall: {}
            )

            applyHosting(rowView, to: cell, verticalMargin: 6)

        case .log:
            cell.selectionStyle = .none
            let logText = currentInstallLog
            let canClear = !currentIsInstallingAny
            let logView = VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Install Log")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if canClear {
                        Button("Clear") {
                            coordinator.parent.onClearLog()
                        }
                        .font(.caption2)
                    }
                }
                if currentIsInstallingAny {
                    Text(logText)
                        .font(.system(.caption2, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    Text(logText)
                        .font(.system(.caption2, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
            }
            .padding(.vertical, 2)

            applyHosting(logView, to: cell, verticalMargin: 4)
        }
    }

    private func applyHosting<Content: View>(_ content: Content, to cell: UITableViewCell, verticalMargin: CGFloat) {
        if #available(iOS 16, *) {
            cell.contentConfiguration = UIHostingConfiguration { content }
                .margins(.vertical, verticalMargin)
        } else {
            cell.contentView.subviews.forEach { $0.removeFromSuperview() }
            let host = UIHostingController(rootView: content)
            host.view.backgroundColor = .clear
            host.view.translatesAutoresizingMaskIntoConstraints = false
            cell.contentView.addSubview(host.view)
            NSLayoutConstraint.activate([
                host.view.leadingAnchor.constraint(equalTo: cell.contentView.leadingAnchor, constant: 16),
                host.view.trailingAnchor.constraint(equalTo: cell.contentView.trailingAnchor, constant: -16),
                host.view.topAnchor.constraint(equalTo: cell.contentView.topAnchor, constant: verticalMargin),
                host.view.bottomAnchor.constraint(equalTo: cell.contentView.bottomAnchor, constant: -verticalMargin)
            ])
        }
    }

    private func reconfigureVisibleCells() {
        for indexPath in tableView.indexPathsForVisibleRows ?? [] {
            guard let item = dataSource.itemIdentifier(for: indexPath),
                  let cell = tableView.cellForRow(at: indexPath) else { continue }
            configure(cell: cell, at: indexPath, for: item)
        }
    }

    func apply(
        groups: [LibraryAppGroup],
        pairingAllowsInstall: Bool,
        showLog: Bool,
        installLog: String,
        isInstallingAny: Bool,
        selectedBundleIds: Set<String>
    ) {
        let groupsChanged = currentGroups != groups
        let hadLogRow = currentShowLog && !currentInstallLog.isEmpty
        let hasLogRow = showLog && !installLog.isEmpty
        let logContentChanged = currentInstallLog != installLog || currentIsInstallingAny != isInstallingAny

        currentGroups = groups
        currentShowLog = showLog
        currentInstallLog = installLog
        currentIsInstallingAny = isInstallingAny

        if !tableView.isEditing {
            tableView.setEditing(true, animated: false)
        }

        if groupsChanged || hadLogRow != hasLogRow {
            var snapshot = NSDiffableDataSourceSnapshot<LibraryTableSection, LibraryTableItem>()
            if !groups.isEmpty {
                snapshot.appendSections([LibraryTableSection.apps])
                snapshot.appendItems(groups.map { LibraryTableItem.app($0.bundleIdentifier) }, toSection: LibraryTableSection.apps)
            }
            if hasLogRow {
                snapshot.appendSections([LibraryTableSection.log])
                snapshot.appendItems([LibraryTableItem.log], toSection: LibraryTableSection.log)
            }
            dataSource.apply(snapshot, animatingDifferences: true) { [weak self] in
                if groupsChanged {
                    self?.reconfigureVisibleCells()
                }
            }
        } else if logContentChanged,
                  hasLogRow,
                  let logIndexPath = dataSource.indexPath(for: .log),
                  let logCell = tableView.cellForRow(at: logIndexPath) {
            configure(cell: logCell, at: logIndexPath, for: .log)
        }

        for (row, group) in groups.enumerated() {
            let ip = IndexPath(row: row, section: 0)
            let shouldBeSelected = selectedBundleIds.contains(group.bundleIdentifier)
            let isSelected = tableView.indexPathsForSelectedRows?.contains(ip) ?? false
            if shouldBeSelected && !isSelected {
                tableView.selectRow(at: ip, animated: false, scrollPosition: .none)
            } else if !shouldBeSelected && isSelected {
                tableView.deselectRow(at: ip, animated: false)
            }
        }

        if let header = tableView.headerView(forSection: 0),
           let updated = coordinator?.makeHeaderView(for: 0) as? UITableViewHeaderFooterView {
            if #available(iOS 16, *) {
                header.contentConfiguration = updated.contentConfiguration
            } else {
                header.contentView.subviews.forEach { $0.removeFromSuperview() }
                for subview in updated.contentView.subviews {
                    subview.translatesAutoresizingMaskIntoConstraints = false
                    header.contentView.addSubview(subview)
                    NSLayoutConstraint.activate([
                        subview.leadingAnchor.constraint(equalTo: header.contentView.leadingAnchor, constant: 16),
                        subview.trailingAnchor.constraint(equalTo: header.contentView.trailingAnchor, constant: -16),
                        subview.topAnchor.constraint(equalTo: header.contentView.topAnchor),
                        subview.bottomAnchor.constraint(equalTo: header.contentView.bottomAnchor)
                    ])
                }
            }
        }
    }
}

// MARK: - Main view

private enum AppTab: Hashable {
    case install
    case apps
    case settings
}

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @StateObject private var vm = InstallViewModel()
    @State private var selectedTab: AppTab = .install
    @State private var activeImporter: ActiveImporter?
    @State private var showingDetailSheet = false
    @State private var selectedLibraryApp: SelectedLibraryApp?
    @State private var pendingGroupDelete: PendingGroupDelete?
    @State private var isGroupDeleteAlertPresented = false
    @State private var isAppsEditMode = false
    @State private var selectedAppBundleIds: Set<String> = []
    @State private var isBulkDeleteAlertPresented = false
    @State private var exportItem: ExportShareItem?
    @State private var isPreparingExport = false
    @State private var appsSearchText = ""
    @State private var installScrollToTopToken = 0
    @State private var appsScrollToTopToken = 0
    @State private var settingsScrollToTopToken = 0
    @AppStorage("librarySortCategory") private var librarySortCategory: LibrarySortCategory = .date
    @AppStorage("librarySortAscending") private var librarySortAscending = false
    @State private var isPairingExpanded = false
    @State private var isVpnExpanded = false
    @State private var pairingCollapseTask: Task<Void, Never>?
    @State private var vpnCollapseTask: Task<Void, Never>?

    private var isPadLayout: Bool {
        horizontalSizeClass == .regular
    }

    private func exitAppsEditMode() {
        isAppsEditMode = false
        selectedAppBundleIds.removeAll()
    }

    private var tabSelectionBinding: Binding<AppTab> {
        Binding(
            get: { selectedTab },
            set: { newValue in
                if newValue == selectedTab {
                    switch newValue {
                    case .install:
                        installScrollToTopToken += 1
                    case .apps:
                        appsScrollToTopToken += 1
                    case .settings:
                        settingsScrollToTopToken += 1
                    }
                } else {
                    selectedTab = newValue
                }
            }
        )
    }

    var body: some View {
        TabView(selection: tabSelectionBinding) {
            installTab
                .tabItem {
                    Label("Install", systemImage: "square.and.arrow.down.fill")
                }
                .tag(AppTab.install)

            appsTab
                .tabItem {
                    Label("Apps", systemImage: "square.stack.3d.up.fill")
                }
                .tag(AppTab.apps)

            settingsTab
                .tabItem {
                    Label("Settings", systemImage: "gearshape.fill")
                }
                .tag(AppTab.settings)
        }
        .onChange(of: scenePhase) { newPhase in
            if newPhase == .active {
                vm.refreshVpnStatus(reason: "foreground")
                vm.refreshStorageUsage()
            }
        }
        .onChange(of: selectedTab) { newTab in
            if newTab != .apps {
                exitAppsEditMode()
                appsSearchText = ""
            }
        }
        .onChange(of: appsSearchText) { query in
            let searching = !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            vm.isAppsSearchActive = searching
            if searching {
                collapseIndicator(isExpanded: $isPairingExpanded, taskStorage: &pairingCollapseTask)
                collapseIndicator(isExpanded: $isVpnExpanded, taskStorage: &vpnCollapseTask)
            }
        }
        .onChange(of: installScrollToTopToken) { token in
            ScrollToTopHelper.scrollTabToTop(tag: .install, token: token)
        }
        .onChange(of: appsScrollToTopToken) { token in
            guard !isAppsEditMode else { return }
            ScrollToTopHelper.scrollTabToTop(tag: .apps, token: token)
        }
        .onChange(of: settingsScrollToTopToken) { token in
            ScrollToTopHelper.scrollTabToTop(tag: .settings, token: token)
        }
        .sheet(item: $activeImporter) { importer in
            DocumentPickerRepresentable(
                contentTypes: importer.contentTypes,
                allowsMultipleSelection: importer.allowsMultipleSelection,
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
                        case .libraryIpa:
                            vm.handleLibraryIpaImport(result)
                        case .libraryIpaMultiple:
                            vm.handleLibraryIpaBatchImport(result)
                        case .importAndSelectIpa:
                            vm.handleImportAndSelectIpa(result)
                        }
                    }
                }
            )
        }
        .sheet(isPresented: $showingDetailSheet) {
            if let metadata = vm.ipaMetadata {
                let detailView = IPADetailSheet(
                    metadata: metadata,
                    sourceFileName: vm.ipaURL?.lastPathComponent ?? "",
                    installedVersionText: vm.installedVersionSummary,
                    catalogBadge: vm.catalogBadge,
                    installAction: vm.installAction,
                    isCheckingInstalled: vm.isCheckingInstalled,
                    isInstalling: vm.isInstalling,
                    isInstalled: vm.isInstalled,
                    progress: vm.progress,
                    canInstall: vm.canInstall,
                    onInstall: {
                        Task { await vm.install() }
                    }
                )

                if #available(iOS 16, *) {
                    detailView
                        .presentationDetents([.large])
                        .presentationDragIndicator(.visible)
                } else {
                    detailView
                }
            }
        }
        .sheet(item: $selectedLibraryApp) { selection in
            if let group = vm.libraryGroup(for: selection.bundleIdentifier) {
                let latest = group.latest
                let metadata = vm.libraryDetailMetadata(for: latest)
                let detailView = IPADetailSheet(
                    metadata: metadata,
                    sourceFileName: latest.storedFileName,
                    installedVersionText: vm.libraryInstalledVersionSummary(for: latest),
                    catalogBadge: vm.libraryCatalogBadges[group.bundleIdentifier],
                    installAction: vm.libraryInstallActions[latest.id] ?? .install,
                    isCheckingInstalled: vm.libraryCheckingIds.contains(latest.id),
                    isInstalling: vm.libraryInstallingId == latest.id,
                    isInstalled: vm.libraryInstalledIds.contains(latest.id),
                    progress: vm.libraryInstallingId == latest.id ? vm.libraryInstallProgress : 0,
                    canInstall: vm.canInstallLibraryItem(latest),
                    onInstall: {
                        Task { await vm.installLibraryApp(latest) }
                    },
                    libraryVersions: group.versions,
                    libraryInstallActions: vm.libraryInstallActions,
                    libraryCheckingIds: vm.libraryCheckingIds,
                    libraryInstallingId: vm.libraryInstallingId,
                    libraryInstalledIds: vm.libraryInstalledIds,
                    libraryInstallProgress: vm.libraryInstallProgress,
                    canInstallVersion: { item in
                        vm.canInstallLibraryItem(item)
                    },
                    onInstallVersion: { item in
                        Task { await vm.installLibraryApp(item) }
                    },
                    onDeleteVersion: { item in
                        vm.removeLibraryApp(item)
                        if vm.libraryGroup(for: selection.bundleIdentifier) == nil {
                            selectedLibraryApp = nil
                        }
                    },
                    onExportVersion: { item in
                        startExportVersion(item)
                    }
                )

                if #available(iOS 16, *) {
                    detailView
                        .presentationDetents([.large])
                        .presentationDragIndicator(.visible)
                } else {
                    detailView
                }
            }
        }
        .alert(
            pendingGroupDelete.map { "Delete \($0.appName)?" } ?? "",
            isPresented: $isGroupDeleteAlertPresented,
            presenting: pendingGroupDelete
        ) { pending in
            Button("Cancel", role: .cancel) {
                pendingGroupDelete = nil
            }
            Button("Delete", role: .destructive) {
                let pending = pendingGroupDelete
                pendingGroupDelete = nil
                DispatchQueue.main.async {
                    withAnimation(.easeInOut(duration: 0.3)) {
                        if selectedLibraryApp?.bundleIdentifier == pending?.bundleIdentifier {
                            selectedLibraryApp = nil
                        }
                        if let pending {
                            vm.removeLibraryGroup(bundleIdentifier: pending.bundleIdentifier)
                        }
                    }
                }
            }
        } message: { pending in
            Text(
                pending.versionCount > 1
                    ? "Remove all \(pending.versionCount) imported versions from your local library?"
                    : "Remove this imported app from your local library?"
            )
        }
        .alert(
            "Duplicate IPA",
            isPresented: Binding(
                get: { vm.pendingDuplicateImport != nil },
                set: { if !$0 { vm.cancelDuplicateImport() } }
            ),
            presenting: vm.pendingDuplicateImport
        ) { _ in
            Button("Cancel", role: .cancel) {
                vm.cancelDuplicateImport()
            }
            Button("Overwrite", role: .destructive) {
                vm.confirmOverwriteDuplicateImport()
            }
        } message: { pending in
            Text("\(pending.existingItem.appName) v\(pending.existingItem.formattedVersion) is already in your library with the exact same file contents. Do you want to overwrite it?")
        }
        .sheet(item: $exportItem, onDismiss: {
            if let current = exportItem {
                vm.cleanupExportItem(current)
            }
        }) { item in
            ActivityViewRepresentable(activityItems: [item.url]) {
                vm.cleanupExportItem(item)
                exportItem = nil
                exitAppsEditMode()
            }
        }
    }

    private func startExportSelectedApps() {
        let targets = selectedAppBundleIds
        guard !targets.isEmpty, !isPreparingExport else { return }
        isPreparingExport = true

        Task {
            do {
                let item = try await Task.detached(priority: .userInitiated) {
                    try await MainActor.run {
                        try vm.makeExportItem(forBundleIdentifiers: targets)
                    }
                }.value
                isPreparingExport = false
                exportItem = item
            } catch {
                isPreparingExport = false
                vm.libraryImportError = "Export failed: \(error.localizedDescription)"
            }
        }
    }

    private func startExportApp(bundleIdentifier: String) {
        guard !isPreparingExport else { return }
        isPreparingExport = true

        Task {
            do {
                let item = try await Task.detached(priority: .userInitiated) {
                    try await MainActor.run {
                        try vm.makeExportItem(forBundleIdentifiers: [bundleIdentifier])
                    }
                }.value
                isPreparingExport = false
                exportItem = item
            } catch {
                isPreparingExport = false
                vm.libraryImportError = "Export failed: \(error.localizedDescription)"
            }
        }
    }

    private func startExportVersion(_ item: LibraryAppItem) {
        guard !isPreparingExport else { return }
        isPreparingExport = true

        Task {
            do {
                let shareItem = try await Task.detached(priority: .userInitiated) {
                    try await MainActor.run {
                        try vm.makeExportItem(forVersion: item)
                    }
                }.value
                isPreparingExport = false
                selectedLibraryApp = nil
                exportItem = shareItem
            } catch {
                isPreparingExport = false
                vm.libraryImportError = "Export failed: \(error.localizedDescription)"
            }
        }
    }

    private func collapseIndicator(
        isExpanded: Binding<Bool>,
        taskStorage: inout Task<Void, Never>?
    ) {
        taskStorage?.cancel()
        taskStorage = nil
        if isExpanded.wrappedValue {
            withAnimation(.easeInOut(duration: 0.35)) {
                isExpanded.wrappedValue = false
            }
        }
    }

    private func triggerTemporaryExpansion(
        isExpanded: Binding<Bool>,
        taskStorage: inout Task<Void, Never>?,
        otherIsExpanded: Binding<Bool>,
        otherTaskStorage: inout Task<Void, Never>?,
        durationNanoseconds: UInt64 = 1_800_000_000
    ) {
        collapseIndicator(isExpanded: otherIsExpanded, taskStorage: &otherTaskStorage)

        taskStorage?.cancel()
        withAnimation(.easeInOut(duration: 0.35)) {
            isExpanded.wrappedValue = true
        }
        taskStorage = Task {
            try? await Task.sleep(nanoseconds: durationNanoseconds)
            guard !Task.isCancelled else { return }
            await MainActor.run {
                withAnimation(.easeInOut(duration: 0.35)) {
                    isExpanded.wrappedValue = false
                }
            }
        }
    }

    private func settingsPairingTitle(for kind: PairingKind) -> String {
        switch kind {
        case .none: return "No Pairing File"
        case .lockdown: return "Lockdown Pairing Unsupported"
        case .remote: return "Remote Pairing Active"
        case .trollstore: return "TrollStore Active"
        }
    }

    private func settingsPairingIcon(for kind: PairingKind) -> String {
        switch kind {
        case .none: return "xmark.seal"
        case .lockdown: return "xmark.seal.fill"
        case .remote: return "checkmark.seal.fill"
        case .trollstore: return "checkmark.seal.fill"
        }
    }

    private func settingsPairingColor(for kind: PairingKind) -> Color {
        switch kind {
        case .none: return .secondary
        case .lockdown: return .red
        case .remote: return .green
        case .trollstore: return .green
        }
    }

    @ViewBuilder
    private var installTab: some View {
        if #available(iOS 16, *) {
            NavigationStack {
                mainContent
                    .navigationTitle("Install")
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            installAddMenu
                        }
                        ToolbarItemGroup(placement: .topBarTrailing) {
                            HStack(spacing: 6) {
                                pairingStatusButton
                                if vm.pairingKind != .trollstore {
                                    vpnStatusButton
                                }
                            }
                        }
                    }
            }
        } else {
            NavigationView {
                mainContent
                    .navigationTitle("Install")
                    .toolbar {
                        ToolbarItem(placement: .navigationBarLeading) {
                            installAddMenu
                        }
                        ToolbarItemGroup(placement: .navigationBarTrailing) {
                            HStack(spacing: 6) {
                                pairingStatusButton
                                if vm.pairingKind != .trollstore {
                                    vpnStatusButton
                                }
                            }
                        }
                    }
            }
            .navigationViewStyle(.stack)
        }
    }

    private var installAddMenu: some View {
        Menu {
            Button {
                vm.logEvent("Tap Install (+) -> Select IPA File")
                activeImporter = .ipa
            } label: {
                Label("Select IPA File", systemImage: "doc.badge.plus")
            }

            Button {
                vm.logEvent("Tap Install (+) -> Import IPA File")
                activeImporter = .importAndSelectIpa
            } label: {
                Label("Import IPA File", systemImage: "square.and.arrow.down.on.square")
            }
        } label: {
            Image(systemName: "plus")
                .font(.subheadline.weight(.semibold))
                .frame(width: 28, height: 28)
        }
        .disabled(vm.isImportingToLibrary || vm.libraryInstallingId != nil)
        .accessibilityLabel("Select or import IPA file")
    }

    @ViewBuilder
    private var appsTab: some View {
        if #available(iOS 16, *) {
            NavigationStack {
                appsContent
                    .navigationTitle("Apps")
                    .searchable(
                        text: $appsSearchText,
                        placement: .automatic,
                        prompt: "Search apps or bundle ID"
                    )
                    .toolbar(isAppsEditMode ? .hidden : .visible, for: .tabBar)
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            appsImportButton
                        }
                        ToolbarItemGroup(placement: .topBarTrailing) {
                            HStack(spacing: 6) {
                                appsPairingStatusButton
                                if vm.pairingKind != .trollstore {
                                    appsVpnStatusButton
                                }
                            }
                        }
                    }
                    .background(TabBarHiddenController(isHidden: isAppsEditMode).allowsHitTesting(false))
            }
        } else {
            NavigationView {
                appsContent
                    .navigationTitle("Apps")
                    .searchable(
                        text: $appsSearchText,
                        placement: .automatic,
                        prompt: "Search apps or bundle ID"
                    )
                    .toolbar {
                        ToolbarItem(placement: .navigationBarLeading) {
                            appsImportButton
                        }
                        ToolbarItemGroup(placement: .navigationBarTrailing) {
                            HStack(spacing: 6) {
                                appsPairingStatusButton
                                if vm.pairingKind != .trollstore {
                                    appsVpnStatusButton
                                }
                            }
                        }
                    }
                    .background(TabBarHiddenController(isHidden: isAppsEditMode).allowsHitTesting(false))
            }
            .navigationViewStyle(.stack)
        }
    }

    private var appsImportButton: some View {
        Menu {
            Button {
                vm.logEvent("Tap Apps (+) -> Import IPA File")
                activeImporter = .libraryIpa
            } label: {
                Label("Import IPA File", systemImage: "doc.badge.plus")
            }

            Button {
                vm.logEvent("Tap Apps (+) -> Import multiple IPA files")
                activeImporter = .libraryIpaMultiple
            } label: {
                Label("Import multiple IPA files", systemImage: "square.stack.3d.up")
            }
        } label: {
            Image(systemName: "plus")
                .font(.subheadline.weight(.semibold))
                .frame(width: 28, height: 28)
        }
        .disabled(vm.isImportingToLibrary || vm.libraryInstallingId != nil)
        .accessibilityLabel("Import IPA files to Apps library")
    }

    private var hasLibraryBannerContent: Bool {
        vm.isImportingToLibrary ||
        vm.libraryInstallingId != nil ||
        vm.libraryInstallProgress > 0 ||
        vm.libraryImportMessage != nil ||
        vm.libraryImportError != nil
    }

    @ViewBuilder
    private var libraryStatusBanner: some View {
        VStack(spacing: 8) {
            if vm.isImportingToLibrary {
                HStack(spacing: 10) {
                    ProgressView()
                    Text("Importing and parsing IPA…")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(12)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            if vm.libraryInstallingId != nil || vm.libraryInstallProgress > 0 {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(vm.libraryInstallingId != nil ? "Installing from library…" : "Install progress")
                            .font(.caption.weight(.medium))
                        Spacer()
                        Text("\(vm.libraryInstallProgress)%")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    ProgressView(value: Double(vm.libraryInstallProgress), total: 100)
                }
                .padding(12)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            if let message = vm.libraryImportMessage {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(.primary)
                    Spacer()
                    Button {
                        vm.libraryImportMessage = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
                .padding(12)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            if let error = vm.libraryImportError {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(error)
                        .font(.caption)
                        .foregroundStyle(.red)
                    Spacer()
                    Button {
                        vm.libraryImportError = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
                .padding(12)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
        }
    }

    private var filteredLibraryGroups: [LibraryAppGroup] {
        let query = appsSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return vm.groupedLibraryApps }
        return vm.groupedLibraryApps.filter { group in
            group.latest.appName.localizedCaseInsensitiveContains(query) ||
            group.bundleIdentifier.localizedCaseInsensitiveContains(query)
        }
    }

    private func defaultAscending(for category: LibrarySortCategory) -> Bool {
        category == .name
    }

    private func selectSortCategory(_ category: LibrarySortCategory) {
        if librarySortCategory == category {
            librarySortAscending.toggle()
        } else {
            librarySortCategory = category
            librarySortAscending = defaultAscending(for: category)
        }
    }

    private func sortedLibraryGroups(_ groups: [LibraryAppGroup]) -> [LibraryAppGroup] {
        groups.sorted { lhs, rhs in
            let result: Bool
            switch librarySortCategory {
            case .date:
                let lDate = lhs.versions.map(\.importedAt).max() ?? .distantPast
                let rDate = rhs.versions.map(\.importedAt).max() ?? .distantPast
                if lDate == rDate {
                    result = lhs.latest.appName.localizedCaseInsensitiveCompare(rhs.latest.appName) == .orderedAscending
                } else {
                    result = librarySortAscending ? (lDate < rDate) : (lDate > rDate)
                }
            case .size:
                let lSize = lhs.latest.fileSizeBytes
                let rSize = rhs.latest.fileSizeBytes
                if lSize == rSize {
                    result = lhs.latest.appName.localizedCaseInsensitiveCompare(rhs.latest.appName) == .orderedAscending
                } else {
                    result = librarySortAscending ? (lSize < rSize) : (lSize > rSize)
                }
            case .name:
                let cmp = lhs.latest.appName.localizedCaseInsensitiveCompare(rhs.latest.appName)
                if cmp == .orderedSame {
                    let lDate = lhs.latest.importedAt
                    let rDate = rhs.latest.importedAt
                    result = lDate > rDate
                } else {
                    result = librarySortAscending ? (cmp == .orderedAscending) : (cmp == .orderedDescending)
                }
            }
            return result
        }
    }

    @ViewBuilder
    private var appsContent: some View {
        let allGroups = vm.groupedLibraryApps
        let groups = sortedLibraryGroups(filteredLibraryGroups)
        let isSearching = !appsSearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let totalLibraryBytes = allGroups
            .flatMap(\.versions)
            .reduce(Int64(0)) { $0 + $1.fileSizeBytes }
        let formattedTotalLibrarySize = ByteCountFormatter.string(
            fromByteCount: totalLibraryBytes,
            countStyle: .file
        )

        if allGroups.isEmpty && !vm.isImportingToLibrary {
            VStack(spacing: 16) {
                Image(systemName: "square.stack.3d.up")
                    .font(.system(size: 44))
                    .foregroundStyle(.secondary)

                Text("No Apps Imported")
                    .font(.title3.weight(.semibold))

                Text("Import .ipa files to build your local app library.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 32)

                Button {
                    vm.logEvent("Tap empty state Import IPA -> presenting library IPA picker")
                    activeImporter = .libraryIpa
                } label: {
                    Label("Import IPA", systemImage: "plus")
                        .font(.subheadline.weight(.semibold))
                }
                .buttonStyle(.borderedProminent)
                .padding(.top, 4)

                if let error = vm.libraryImportError {
                    Text(error)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 24)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(.systemGroupedBackground))
        } else if groups.isEmpty && isSearching {
            VStack(spacing: 12) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 40))
                    .foregroundStyle(.secondary)

                Text("No Matching Apps")
                    .font(.title3.weight(.semibold))

                Text("No apps match \"\(appsSearchText)\".")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 32)

                Button("Clear Search") {
                    appsSearchText = ""
                }
                .buttonStyle(.bordered)
                .padding(.top, 4)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(.systemGroupedBackground))
        } else {
            VStack(spacing: 0) {
                if hasLibraryBannerContent {
                    libraryStatusBanner
                        .padding(.horizontal)
                        .padding(.top, 10)
                        .padding(.bottom, 6)
                        .background(Color(.systemGroupedBackground))
                }

                if !groups.isEmpty || (vm.showLog && !vm.libraryInstallLog.isEmpty) {
                    if isAppsEditMode {
                        LibraryEditTableViewRepresentable(
                            groups: groups,
                            pairingAllowsInstall: vm.pairingKind.allowsInstall,
                            showLog: vm.showLog,
                            installLog: vm.libraryInstallLog,
                            isInstallingAny: vm.libraryInstallingId != nil,
                            isEditing: $isAppsEditMode,
                            selectedBundleIds: $selectedAppBundleIds,
                            vm: vm,
                            onClearLog: {
                                vm.clearLibraryInstallLog()
                            }
                        )
                        .background(Color(.systemGroupedBackground))
                        .ignoresSafeArea(.container, edges: .bottom)
                        .overlay(alignment: .bottomTrailing) {
                            let hasSelection = !selectedAppBundleIds.isEmpty
                            Button(role: .destructive) {
                                isBulkDeleteAlertPresented = true
                            } label: {
                                Group {
                                    if isPadLayout {
                                        Text("Delete")
                                            .font(.headline)
                                            .padding(.horizontal, 20)
                                            .padding(.vertical, 12)
                                    } else {
                                        Image(systemName: "trash")
                                            .font(.headline)
                                            .frame(width: 48, height: 48)
                                    }
                                }
                                .foregroundStyle(hasSelection ? Color.primary : Color.secondary.opacity(0.5))
                                .background {
                                    if #available(iOS 26, *) {
                                        Capsule()
                                            .fill(.clear)
                                            .glassEffect(.regular.interactive(), in: Capsule())
                                    } else {
                                        Capsule()
                                            .fill(.ultraThinMaterial)
                                    }
                                }
                                .clipShape(Capsule())
                            }
                            .contentShape(Capsule())
                            .buttonStyle(.plain)
                            .shadow(color: .black.opacity(0.12), radius: 10, y: 4)
                            .disabled(!hasSelection)
                            .padding(.trailing, 20)
                            .padding(.bottom, 12)
                            .accessibilityLabel("Delete selected apps")
                        }
                        .overlay(alignment: .bottomLeading) {
                            let hasSelection = !selectedAppBundleIds.isEmpty
                            Button {
                                startExportSelectedApps()
                            } label: {
                                Group {
                                    if isPreparingExport {
                                        ProgressView()
                                            .controlSize(.small)
                                            .frame(width: 48, height: 48)
                                    } else if isPadLayout {
                                        Text("Export")
                                            .font(.headline)
                                            .padding(.horizontal, 20)
                                            .padding(.vertical, 12)
                                    } else {
                                        Image(systemName: "square.and.arrow.up")
                                            .font(.headline)
                                            .frame(width: 48, height: 48)
                                    }
                                }
                                .foregroundStyle(hasSelection ? Color.primary : Color.secondary.opacity(0.5))
                                .background {
                                    if #available(iOS 26, *) {
                                        Capsule()
                                            .fill(.clear)
                                            .glassEffect(.regular.interactive(), in: Capsule())
                                    } else {
                                        Capsule()
                                            .fill(.ultraThinMaterial)
                                    }
                                }
                                .clipShape(Capsule())
                            }
                            .contentShape(Capsule())
                            .buttonStyle(.plain)
                            .shadow(color: .black.opacity(0.12), radius: 10, y: 4)
                            .disabled(!hasSelection || isPreparingExport)
                            .padding(.leading, 20)
                            .padding(.bottom, 12)
                            .accessibilityLabel("Export selected apps")
                        }
                        .alert(
                            "Delete \(selectedAppBundleIds.count) \(selectedAppBundleIds.count == 1 ? "App" : "Apps")?",
                            isPresented: $isBulkDeleteAlertPresented,
                            presenting: selectedAppBundleIds
                        ) { targets in
                            Button("Cancel", role: .cancel) {}
                            Button("Delete", role: .destructive) {
                                if let current = selectedLibraryApp, targets.contains(current.bundleIdentifier) {
                                    selectedLibraryApp = nil
                                }
                                vm.removeLibraryGroups(bundleIdentifiers: targets)
                                exitAppsEditMode()
                            }
                        } message: { targets in
                            Text(
                                targets.count == 1
                                    ? "Remove this app and all of its imported versions from your local library?"
                                    : "Remove these \(targets.count) apps and all of their imported versions from your local library?"
                            )
                        }
                    } else {
                        List {
                            if !groups.isEmpty {
                                Section {
                                    ForEach(groups) { group in
                                        let latest = group.latest
                                        LibraryAppRow(
                                            item: latest,
                                            versionCount: group.versions.count,
                                            icon: vm.libraryIcon(for: latest),
                                            installedVersionText: vm.libraryInstalledVersionSummary(for: latest),
                                            catalogBadge: vm.libraryCatalogBadges[group.bundleIdentifier],
                                            installAction: vm.libraryInstallActions[latest.id] ?? .install,
                                            isChecking: vm.libraryCheckingIds.contains(latest.id),
                                            isInstalling: vm.libraryInstallingId == latest.id,
                                            isInstalled: vm.libraryInstalledIds.contains(latest.id),
                                            canInstall: vm.canInstallLibraryItem(latest),
                                            onTapRow: {
                                                selectedLibraryApp = SelectedLibraryApp(bundleIdentifier: group.bundleIdentifier)
                                            },
                                            onInstall: {
                                                Task { await vm.installLibraryApp(latest) }
                                            }
                                        )
                                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                            Button {
                                                pendingGroupDelete = PendingGroupDelete(
                                                    bundleIdentifier: group.bundleIdentifier,
                                                    appName: group.latest.appName,
                                                    versionCount: group.versions.count
                                                )
                                                isGroupDeleteAlertPresented = true
                                            } label: {
                                                Label("Delete", systemImage: "trash")
                                            }
                                            .tint(.red)
                                        }
                                        .contextMenu {
                                            Button {
                                                startExportApp(bundleIdentifier: group.bundleIdentifier)
                                            } label: {
                                                Label("Export IPAs", systemImage: "square.and.arrow.up")
                                            }
                                            .disabled(isPreparingExport)

                                            Divider()

                                            Button(role: .destructive) {
                                                pendingGroupDelete = PendingGroupDelete(
                                                    bundleIdentifier: group.bundleIdentifier,
                                                    appName: group.latest.appName,
                                                    versionCount: group.versions.count
                                                )
                                                isGroupDeleteAlertPresented = true
                                            } label: {
                                                Label("Delete from Library", systemImage: "trash")
                                            }
                                        }
                                    }
                                } header: {
                                    HStack {
                                        if isSearching {
                                            Text("\(groups.count) of \(allGroups.count) Apps")
                                        } else {
                                            Text("\(groups.count) \(groups.count == 1 ? "App" : "Apps")")
                                        }

                                        Text("•")
                                            .foregroundStyle(.tertiary)

                                        Text(formattedTotalLibrarySize)
                                            .foregroundStyle(.secondary)

                                        Spacer()

                                        Menu {
                                            Button {
                                                selectedAppBundleIds.removeAll()
                                                isAppsEditMode = true
                                            } label: {
                                                Label("Select", systemImage: "checkmark.circle")
                                            }

                                            Divider()

                                            ForEach(LibrarySortCategory.allCases) { category in
                                                let isActive = librarySortCategory == category
                                                let directionLabel: String = {
                                                    switch category {
                                                    case .date:
                                                        return isActive && librarySortAscending ? "Oldest First" : "Newest First"
                                                    case .size:
                                                        return isActive && librarySortAscending ? "Smallest First" : "Largest First"
                                                    case .name:
                                                        return isActive && !librarySortAscending ? "Z–A" : "A–Z"
                                                    }
                                                }()

                                                Button {
                                                    withAnimation(.snappy(duration: 0.25)) {
                                                        selectSortCategory(category)
                                                    }
                                                } label: {
                                                    HStack {
                                                        Text("\(category.title) (\(directionLabel))")
                                                        if isActive {
                                                            Image(systemName: librarySortAscending ? "chevron.up" : "chevron.down")
                                                        }
                                                    }
                                                }
                                            }
                                        } label: {
                                            Image(systemName: "ellipsis.circle")
                                                .font(.title3)
                                                .imageScale(.large)
                                                .foregroundStyle(.secondary)
                                                .frame(width: 44, height: 44, alignment: .trailing)
                                                .contentShape(Rectangle())
                                        }
                                        .buttonStyle(.plain)
                                        .padding(.trailing, -10)
                                        .accessibilityLabel("App actions and sort")
                                    }
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .textCase(nil)
                                } footer: {
                                    if !vm.pairingKind.allowsInstall {
                                        Text("Import a Remote Pairing file in Settings to install apps from your library.")
                                    }
                                }
                            }

                            if vm.showLog && !vm.libraryInstallLog.isEmpty {
                                Section {
                                    VStack(alignment: .leading, spacing: 6) {
                                        HStack {
                                            Text("Install Log")
                                                .font(.caption2.weight(.semibold))
                                                .foregroundStyle(.secondary)
                                            Spacer()
                                            if vm.libraryInstallingId == nil {
                                                Button("Clear") {
                                                    vm.clearLibraryInstallLog()
                                                }
                                                .font(.caption2)
                                            }
                                        }
                                        if vm.libraryInstallingId == nil {
                                            Text(vm.libraryInstallLog)
                                                .font(.system(.caption2, design: .monospaced))
                                                .frame(maxWidth: .infinity, alignment: .leading)
                                                .textSelection(.enabled)
                                        } else {
                                            Text(vm.libraryInstallLog)
                                                .font(.system(.caption2, design: .monospaced))
                                                .frame(maxWidth: .infinity, alignment: .leading)
                                        }
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }
                        .listStyle(.insetGrouped)
                        .refreshable {
                            await vm.refreshVpnStatusAsync(reason: "apps_pull_to_refresh")
                            if vm.vpnStatus == .active && !vm.isAppsSearchActive {
                                vm.refreshLibraryInstalledStatuses()
                            }
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var settingsTab: some View {
        if #available(iOS 16, *) {
            NavigationStack {
                settingsContent
                    .navigationTitle("Settings")
            }
        } else {
            NavigationView {
                settingsContent
                    .navigationTitle("Settings")
            }
            .navigationViewStyle(.stack)
        }
    }

    private var settingsContent: some View {
        List {
            Section {
                HStack(spacing: 10) {
                    Image(systemName: settingsPairingIcon(for: vm.pairingKind))
                        .foregroundStyle(settingsPairingColor(for: vm.pairingKind))
                        .font(.body)

                    Text(settingsPairingTitle(for: vm.pairingKind))
                        .font(.body)
                        .lineLimit(1)

                    Spacer()

                    if vm.pairingKind != .trollstore {
                        if vm.hasPairingFile {
                            Button(role: .destructive) {
                                vm.removePairingFile()
                            } label: {
                                Image(systemName: "minus")
                                    .foregroundStyle(.red)
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Remove pairing file")
                        } else {
                            Button {
                                vm.logEvent("Tap pairing (+) in Settings -> presenting sheet")
                                activeImporter = .pairing
                            } label: {
                                Image(systemName: "plus")
                                    .font(.body.weight(.semibold))
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Add pairing file")
                        }
                    }
                }
            } header: {
                Text("Pairing")
            } footer: {
                if vm.pairingKind == .trollstore {
                    Text("Installed via TrollStore / TrollStore Lite — pairing file and VPN tunnel are not required")
                } else {
                    Text("Currently only compatible with iOS 17.4+ for Remote Pairing")
                }
            }
            if vm.pairingKind != .trollstore {
            Section {
                HStack(spacing: 10) {
                    Image(systemName: vm.vpnStatus.systemImage)
                        .foregroundStyle(vm.vpnStatus.tintColor)
                        .font(.body)

                    Text(vm.vpnStatus.shortText)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    Spacer()

                    Button {
                        vm.vpnStatus = .checking
                        vm.refreshVpnStatus(reason: "settings_tap")
                    } label: {
                        Group {
                            if vm.vpnStatus == .checking {
                                ProgressView()
                                    .controlSize(.regular)
                            } else {
                                Image(systemName: "arrow.clockwise")
                                    .font(.body.weight(.semibold))
                                    .foregroundStyle(Color.secondary)
                            }
                        }
                    }
                    .buttonStyle(.borderless)
                    .disabled(vm.vpnStatus == .checking)
                    .accessibilityLabel(vm.vpnStatus == .checking ? "Checking VPN status" : "Refresh VPN status")
                }
            } header: {
                Text("VPN Tunnel")
            } footer: {
                Text("LocalDevVPN or SideStore VPN must be active to communicate with the device")
            }
            }
            Section {
                HStack(spacing: 10) {
                    Image(systemName: "internaldrive")
                        .foregroundStyle(.secondary)
                        .font(.body)

                    VStack(alignment: .leading, spacing: 2) {
                        Text("Cache")
                            .font(.body)
                        Text(vm.formattedCacheSize)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }

                    Spacer()

                    Button(role: .destructive) {
                        vm.clearCacheFiles()
                    } label: {
                        if vm.isClearingCache {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Clear")
                        }
                    }
                    .disabled(vm.isClearingCache || vm.cacheBytes == 0)
                }

                HStack(spacing: 10) {
                    Image(systemName: "clock.arrow.circlepath")
                        .foregroundStyle(.secondary)
                        .font(.body)

                    VStack(alignment: .leading, spacing: 2) {
                        Text("Temporary Files")
                            .font(.body)
                        Text(vm.formattedTempSize)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }

                    Spacer()

                    Button(role: .destructive) {
                        vm.clearTempFiles()
                    } label: {
                        if vm.isClearingCache {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Clear")
                        }
                    }
                    .disabled(vm.isClearingCache || vm.tempBytes == 0 || vm.isImportingToLibrary)
                }

                if let cacheError = vm.cacheClearError {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text(cacheError)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Dismiss") {
                            vm.cacheClearError = nil
                        }
                        .font(.caption)
                    }
                }
            } header: {
                Text("Storage Management")
            } footer: {
                Text("Removes temporary IPA staging, export archives, and cached data")
            }

            Section("Diagnostics") {
                Toggle("Show Log", isOn: $vm.showLog)
            }
        }
        .refreshable {
            await vm.refreshVpnStatusAsync(reason: "settings_pull_to_refresh")
        }
    }

    private var pairingStatusButton: some View {
        Button {
            guard vm.pairingKind != .trollstore else { return }
            vm.logEvent("Tap pairing -> presenting sheet")
            activeImporter = .pairing
        } label: {
            HStack(spacing: 6) {
                Image(systemName: vm.pairingKind.statusIcon)
                    .font(.body)
                    .foregroundStyle(vm.pairingKind.statusColor)
                Text(vm.pairingKind.statusText)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 4)
            .clipShape(Capsule())
        }
        .buttonStyle(.plain)
        .disabled(vm.pairingKind == .trollstore)
        .accessibilityLabel(vm.pairingKind == .trollstore
            ? "TrollStore mode active."
            : "\(vm.pairingKind.statusText). Tap to import pairing file.")
    }

    private var vpnStatusButton: some View {
        Button {
            vm.refreshVpnStatus(reason: "tap")
        } label: {
            Image(systemName: vm.vpnStatus.systemImage)
                .font(.body)
                .foregroundStyle(vm.vpnStatus.tintColor)
                .padding(.horizontal, 6)
                .padding(.vertical, 4)
                .clipShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("VPN status: \(vm.vpnStatus.shortText). Tap to refresh.")
    }

    private var appsPairingStatusButton: some View {
        ExpandableStatusPill(
            systemImage: vm.pairingKind.statusIcon,
            tintColor: vm.pairingKind.statusColor,
            text: vm.pairingKind.statusText,
            isExpanded: false,
            iconSize: 20,
            iconFont: .subheadline.weight(.semibold),
            textFont: .caption.weight(.medium),
            horizontalPaddingCollapsed: 10,
            horizontalPaddingExpanded: 12,
            verticalPadding: 7,
            expandedSpacing: 8
        )
        .accessibilityLabel("\(vm.pairingKind.statusText). Pairing status.")
    }

    private var appsVpnStatusButton: some View {
        Button {
            vm.refreshVpnStatus(reason: "tap")
            triggerTemporaryExpansion(
                isExpanded: $isVpnExpanded,
                taskStorage: &vpnCollapseTask,
                otherIsExpanded: $isPairingExpanded,
                otherTaskStorage: &pairingCollapseTask
            )
        } label: {
            ExpandableStatusPill(
                systemImage: vm.vpnStatus.systemImage,
                tintColor: vm.vpnStatus.tintColor,
                text: vm.vpnStatus.shortText,
                isExpanded: isVpnExpanded,
                iconSize: 20,
                iconFont: .subheadline.weight(.semibold),
                textFont: .caption.weight(.medium),
                horizontalPaddingCollapsed: 10,
                horizontalPaddingExpanded: 12,
                verticalPadding: 7,
                expandedSpacing: 8
            )
        }
        .buttonStyle(.plain)
        .accessibilityLabel("VPN status: \(vm.vpnStatus.shortText). Tap to refresh and show status.")
    }

    @ViewBuilder
    private var mainContent: some View {
        ScrollView {
            VStack(spacing: 20) {
                if vm.pairingKind != .trollstore {
                    Label(
                        "Activate LocalDevVPN (or SideStore VPN) before installing",
                        systemImage: "network"
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                Button {
                    vm.logEvent("Tap ipa -> presenting sheet")
                    activeImporter = .ipa
                } label: {
                    Label(
                        vm.ipaURL.map { $0.lastPathComponent } ?? "Select IPA File",
                        systemImage: "doc.badge.plus"
                    )
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .padding(.horizontal)

                if vm.isParsingIpa {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("Reading IPA metadata…")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal)
                } else if let metadata = vm.ipaMetadata {
                    IPAPreviewCard(
                        metadata: metadata,
                        installedVersionText: vm.installedVersionSummary,
                        catalogBadge: vm.catalogBadge,
                        installAction: vm.installAction,
                        isCheckingInstalled: vm.isCheckingInstalled,
                        isInstalling: vm.isInstalling,
                        isInstalled: vm.isInstalled,
                        canInstall: vm.canInstall,
                        onTapCard: {
                            showingDetailSheet = true
                        },
                        onInstall: {
                            Task { await vm.install() }
                        }
                    )
                    .padding(.horizontal)
                }

                if vm.isInstalling || vm.progress > 0 {
                    ProgressView(value: Double(vm.progress), total: 100)
                        .padding(.horizontal)
                    Text("\(vm.progress)%")
                        .font(.caption.monospacedDigit())
                }

                if vm.showLog {
                    ScrollView {
                        if vm.isInstalling {
                            Text(vm.log)
                                .font(.system(.caption, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        } else {
                            Text(vm.log)
                                .font(.system(.caption, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                        }
                    }
                    .frame(maxHeight: 220)
                    .padding(8)
                    .background(.regularMaterial)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .padding(.horizontal)
                }
            }
            .padding(.vertical)
        }
        .refreshable {
            await vm.refreshVpnStatusAsync(reason: "install_pull_to_refresh")
        }
    }
}

// MARK: - View model

@MainActor
final class InstallViewModel: ObservableObject {
    @Published var pairingKind: PairingKind = .none
    @Published var vpnStatus: VpnTunnelStatus = .checking
    @Published var ipaURL: URL?
    @Published var ipaMetadata: IPAMetadata?
    @Published var isParsingIpa = false
    @Published var isCheckingInstalled = false
    @Published var isInstalling = false
    @Published var isInstalled = false
    @Published var catalogBadge: CatalogBadge?
    @Published var installAction: InstallAction = .install
    @Published var installedStatus: InstalledAppStatus?
    @Published var progress: Int32 = 0
    @Published var log = "Ready.\n"

    // Library (Apps tab)
    @Published var importedApps: [LibraryAppItem] = []
    @Published var isImportingToLibrary = false
    @Published var libraryImportMessage: String?
    @Published var libraryImportError: String?
    @Published var libraryInstalledStatuses: [UUID: InstalledAppStatus] = [:]
    @Published var libraryInstallActions: [UUID: InstallAction] = [:]
    @Published var libraryCheckingIds: Set<UUID> = []
    @Published var libraryInstallingId: UUID?
    @Published var libraryInstalledIds: Set<UUID> = []
    @Published var libraryInstallProgress: Int32 = 0
    @Published var libraryInstallLog = ""
    @Published var libraryCatalogBadges: [String: CatalogBadge] = [:]
    @Published var showLog: Bool = UserDefaults.standard.object(forKey: "appstoreminus.showLog") as? Bool ?? false {
        didSet {
            UserDefaults.standard.set(showLog, forKey: "appstoreminus.showLog")
        }
    }
    private var libraryCatalogCheckedIds: Set<String> = []

    @Published var cacheBytes: Int64 = 0
    @Published var tempBytes: Int64 = 0
    @Published var isClearingCache = false
    @Published var cacheClearError: String?

    var formattedCacheSize: String {
        ByteCountFormatter.string(fromByteCount: cacheBytes, countStyle: .file)
    }

    var formattedTempSize: String {
        ByteCountFormatter.string(fromByteCount: tempBytes, countStyle: .file)
    }

    private var pairingURL: URL?
    private var hasActiveIpaSecurityScope = false
    private var delistedLookupTask: Task<Void, Never>?
    private var vpnPollTask: Task<Void, Never>?
    private var vpnBackgroundLoopTask: Task<Void, Never>?
    private var libraryProgressResetTask: Task<Void, Never>?

    nonisolated private let logBufferLock = NSLock()
    nonisolated(unsafe) private var pendingMainLogLines: [String] = []
    nonisolated(unsafe) private var pendingLibraryLogLines: [String] = []
    private var logFlushTask: Task<Void, Never>?

    var isAppsSearchActive = false
    private var libraryIconsCache: [UUID: UIImage] = [:]

    var groupedLibraryApps: [LibraryAppGroup] {
        let grouped = Dictionary(grouping: importedApps, by: { $0.bundleIdentifier })
        return grouped.compactMap { bundleId, items in
            let sorted = items.sorted(by: isLibraryItemNewer)
            guard !sorted.isEmpty else { return nil }
            return LibraryAppGroup(bundleIdentifier: bundleId, versions: sorted)
        }
        .sorted { lhs, rhs in
            let lLatest = lhs.versions.map(\.importedAt).max() ?? .distantPast
            let rLatest = rhs.versions.map(\.importedAt).max() ?? .distantPast
            return lLatest > rLatest
        }
    }

    func libraryGroup(for bundleIdentifier: String) -> LibraryAppGroup? {
        groupedLibraryApps.first(where: { $0.bundleIdentifier == bundleIdentifier })
    }

    var hasPairingFile: Bool {
        pairingKind != .none || pairingURL != nil
    }

    var canInstall: Bool {
        pairingKind.allowsInstall && ipaURL != nil && !isInstalled
    }

    var installedVersionSummary: String? {
        guard let status = installedStatus, status.installed, !status.short_version.isEmpty else {
            return nil
        }
        if status.build_version.isEmpty || status.build_version == status.short_version {
            return "v\(status.short_version)"
        }
        return "v\(status.short_version) (\(status.build_version))"
    }

    func libraryInstalledVersionSummary(for item: LibraryAppItem) -> String? {
        guard let status = libraryInstalledStatuses[item.id], status.installed, !status.short_version.isEmpty else {
            return nil
        }
        if status.build_version.isEmpty || status.build_version == status.short_version {
            return "v\(status.short_version)"
        }
        return "v\(status.short_version) (\(status.build_version))"
    }

    func libraryDetailMetadata(for item: LibraryAppItem) -> IPAMetadata {
        IPAMetadata(
            appName: item.appName,
            bundleIdentifier: item.bundleIdentifier,
            version: item.version,
            buildNumber: item.buildNumber,
            minimumOSVersion: item.minimumOSVersion,
            executableName: nil,
            compatibility: item.compatibility,
            fileSizeBytes: item.fileSizeBytes,
            fairPlayStatus: FairPlayStatus(displayLabel: item.fairPlayLabel),
            icon: libraryIcon(for: item)
        )
    }

    func canInstallLibraryItem(_ item: LibraryAppItem) -> Bool {
        pairingKind.allowsInstall && libraryInstallingId == nil && !libraryInstalledIds.contains(item.id)
    }

    init() {
        if TrollStoreEnvironment.isActive {
            pairingKind = .trollstore
            appendLog("Detected TrollStore / TrollStore Lite environment → pairing bypassed.")
        } else if let url = Self.persistedPairingURL(), FileManager.default.fileExists(atPath: url.path) {
            pairingURL = url
            pairingKind = classifyPairingFile(at: url)
            appendLog("Loaded saved pairing file: \(url.path) → \(pairingKind.statusText)")
        } else {
            appendLog("No saved pairing file on launch.")
        }

        loadLibraryIndex()
        startBackgroundVpnPolling()
        refreshVpnStatus(reason: "launch")
        refreshLibraryInstalledStatuses()
        refreshLibraryCatalogBadges()
        refreshStorageUsage()
    }

    deinit {
        vpnPollTask?.cancel()
        vpnBackgroundLoopTask?.cancel()
        libraryProgressResetTask?.cancel()
        logFlushTask?.cancel()
    }

    func logEvent(_ line: String) {
        appendLog("[LOG] \(line)")
    }

    func refreshVpnStatus(reason: String = "manual") {
        vpnPollTask?.cancel()
        if reason == "tap" {
            vpnStatus = .checking
        }

        vpnPollTask = Task {
            let active = await Task.detached(priority: .utility) {
                await VpnTunnelMonitor.checkTunnelActive()
            }.value

            guard !Task.isCancelled else { return }
            let nextStatus: VpnTunnelStatus = active ? .active : .inactive
            if self.vpnStatus != nextStatus {
                let previous = self.vpnStatus
                self.vpnStatus = nextStatus
                self.appendLog("VPN status (\(reason)) → \(active ? "active" : "inactive")")

                if active && previous != .active {
                    self.isInstalled = false
                    self.libraryInstalledIds.removeAll()
                    if let metadata = self.ipaMetadata {
                        self.checkInstalledStatusIfPossible(for: metadata)
                    }
                    self.refreshLibraryInstalledStatuses()
                }
            }

            let manualRefresh = reason == "tap" || reason == "settings_tap" || reason.hasSuffix("pull_to_refresh")
            if manualRefresh {
                self.isInstalled = false
                self.libraryInstalledIds.removeAll()
                if let metadata = self.ipaMetadata {
                    self.checkInstalledStatusIfPossible(for: metadata)
                }
                if !self.isAppsSearchActive {
                    self.refreshLibraryInstalledStatuses()
                }
            }
        }
    }

    func refreshVpnStatusAsync(reason: String = "pull_to_refresh") async {
        vpnPollTask?.cancel()
        vpnStatus = .checking

        let active = await Task.detached(priority: .utility) {
            await VpnTunnelMonitor.checkTunnelActive()
        }.value

        guard !Task.isCancelled else { return }
        let nextStatus: VpnTunnelStatus = active ? .active : .inactive
        let previous = self.vpnStatus
        self.vpnStatus = nextStatus

        if previous != nextStatus {
            self.appendLog("VPN status (\(reason)) → \(active ? "active" : "inactive")")
        }

        if active && previous != .active {
            self.isInstalled = false
            self.libraryInstalledIds.removeAll()
            if let metadata = self.ipaMetadata {
                self.checkInstalledStatusIfPossible(for: metadata)
            }
            if !self.isAppsSearchActive {
                self.refreshLibraryInstalledStatuses()
            }
        }

        let manualRefresh = reason == "tap" || reason == "settings_tap" || reason.hasSuffix("pull_to_refresh")
        if manualRefresh {
            self.isInstalled = false
            self.libraryInstalledIds.removeAll()
            if let metadata = self.ipaMetadata {
                self.checkInstalledStatusIfPossible(for: metadata)
            }
            if !self.isAppsSearchActive {
                self.refreshLibraryInstalledStatuses()
            }
        }
    }

    private func startBackgroundVpnPolling() {
        vpnBackgroundLoopTask?.cancel()
        vpnBackgroundLoopTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 6_000_000_000)
                guard !Task.isCancelled, let self else { break }
                let active = await Task.detached(priority: .utility) {
                    await VpnTunnelMonitor.checkTunnelActive()
                }.value
                guard !Task.isCancelled else { break }
                let nextStatus: VpnTunnelStatus = active ? .active : .inactive
                if self.vpnStatus != nextStatus {
                    let previous = self.vpnStatus
                    self.vpnStatus = nextStatus
                    if active && previous != .active {
                        self.isInstalled = false
                        self.libraryInstalledIds.removeAll()
                        if let metadata = self.ipaMetadata {
                            self.checkInstalledStatusIfPossible(for: metadata)
                        }
                        if !self.isAppsSearchActive {
                            self.refreshLibraryInstalledStatuses()
                        }
                    }
                }
            }
        }
    }

    func removePairingFile() {
        if let url = pairingURL ?? Self.persistedPairingURL() {
            let fm = FileManager.default
            if fm.fileExists(atPath: url.path) {
                do {
                    try fm.removeItem(at: url)
                    appendLog("Removed saved pairing file: \(url.path)")
                } catch {
                    let nsErr = error as NSError
                    appendLog("Failed to remove pairing file: \(nsErr.localizedDescription) (domain=\(nsErr.domain) code=\(nsErr.code))")
                }
            }
        }
        pairingURL = nil
        pairingKind = TrollStoreEnvironment.isActive ? .trollstore : .none
        installAction = .install
        installedStatus = nil
        libraryInstalledStatuses.removeAll()
        libraryInstallActions.removeAll()
        libraryCheckingIds.removeAll()
        appendLog("Pairing cleared → No Pairing File Loaded")
    }

    func handlePairingImport(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let src = urls.first else { return }

            let ext = src.pathExtension.lowercased()
            guard ext == "mobiledevicepairing" || ext == "plist" else {
                appendLog("Rejected non-pairing file: \(src.lastPathComponent)")
                return
            }

            let scoped = src.startAccessingSecurityScopedResource()
            defer {
                if scoped {
                    src.stopAccessingSecurityScopedResource()
                }
            }

            let detectedKind = classifyPairingFile(at: src)
            guard detectedKind != .none else {
                appendLog("Rejected invalid pairing file: \(src.lastPathComponent)")
                return
            }

            do {
                let dest = try Self.copyToAppSupport(src, name: "device.mobiledevicepairing") { [weak self] msg in
                    Task { @MainActor in self?.logEvent(msg) }
                }
                pairingURL = dest
                pairingKind = TrollStoreEnvironment.isActive ? .trollstore : classifyPairingFile(at: dest)
                appendLog("Pairing file imported → \(pairingKind.statusText)")
                refreshVpnStatus(reason: "pairing_import")

                if let metadata = ipaMetadata {
                    checkInstalledStatusIfPossible(for: metadata)
                }
                refreshLibraryInstalledStatuses()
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
            guard let src = urls.first else { return }
            guard src.pathExtension.lowercased() == "ipa" else {
                appendLog("Rejected non-IPA file: \(src.lastPathComponent)")
                return
            }

            clearSelectedIpa()

            let scoped = src.startAccessingSecurityScopedResource()
            hasActiveIpaSecurityScope = scoped

            guard Self.isReadableFile(at: src) else {
                let fm = FileManager.default
                let exists = fm.fileExists(atPath: src.path)
                var isDir: ObjCBool = false
                _ = fm.fileExists(atPath: src.path, isDirectory: &isDir)
                let values = try? src.resourceValues(forKeys: [.ubiquitousItemDownloadingStatusKey, .isUbiquitousItemKey])
                appendLog("Selected IPA is not readable; clearing selection: \(src.lastPathComponent) (exists=\(exists) isDir=\(isDir.boolValue) scoped=\(scoped) ubiquitous=\(values?.isUbiquitousItem ?? false) downloadStatus=\(String(describing: values?.ubiquitousItemDownloadingStatus)) path=\(src.path))")
                clearSelectedIpa()
                return
            }

            ipaURL = src
            appendLog("Selected IPA: \(src.lastPathComponent)")
            refreshVpnStatus(reason: "ipa_import")
            parseSelectedIpa(at: src, alreadyScoped: scoped)
        case .failure(let err):
            let nsErr = err as NSError
            appendLog("IPA import failed/cancelled: \(nsErr.localizedDescription) (domain=\(nsErr.domain) code=\(nsErr.code))")
        }
    }

    func handleLibraryIpaImport(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let src = urls.first else { return }
            guard src.pathExtension.lowercased() == "ipa" else {
                libraryImportError = "Please select a valid .ipa file."
                appendLog("Library rejected non-IPA file: \(src.lastPathComponent)")
                return
            }
            beginLibraryImport(from: src, stageForInstall: false)
        case .failure(let err):
            if err is CancellationError { return }
            let nsErr = err as NSError
            libraryImportError = nsErr.localizedDescription
            appendLog("Library import failed: \(nsErr.localizedDescription)")
        }
    }

    func handleImportAndSelectIpa(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let src = urls.first else { return }
            guard src.pathExtension.lowercased() == "ipa" else {
                libraryImportError = "Please select a valid .ipa file."
                appendLog("Import & select rejected non-IPA file: \(src.lastPathComponent)")
                return
            }
            beginLibraryImport(from: src, stageForInstall: true)
        case .failure(let err):
            if err is CancellationError { return }
            let nsErr = err as NSError
            libraryImportError = nsErr.localizedDescription
            appendLog("Import & select failed: \(nsErr.localizedDescription)")
        }
    }

    func handleLibraryIpaBatchImport(_ result: Result<[URL], Error>) {
        libraryImportMessage = nil
        libraryImportError = nil

        switch result {
        case .success(let urls):
            let ipaURLs = urls.filter { $0.pathExtension.lowercased() == "ipa" }
            let rejected = urls.count - ipaURLs.count
            if rejected > 0 {
                appendLog("Batch import skipped \(rejected) non-IPA file(s)")
            }
            guard !ipaURLs.isEmpty else {
                libraryImportError = "Please select valid .ipa files."
                return
            }

            isImportingToLibrary = true
            let stagingDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("IPAImportBatch-\(UUID().uuidString)", isDirectory: true)
            try? FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)

            var stagedURLs: [URL] = []
            for url in ipaURLs {
                let didAccess = url.startAccessingSecurityScopedResource()
                let destination = stagingDir.appendingPathComponent("\(UUID().uuidString).ipa")
                do {
                    try FileManager.default.copyItem(at: url, to: destination)
                    stagedURLs.append(destination)
                } catch {
                    appendLog("Batch import failed to stage \(url.lastPathComponent): \(error.localizedDescription)")
                }
                if didAccess {
                    url.stopAccessingSecurityScopedResource()
                }
            }

            guard !stagedURLs.isEmpty else {
                isImportingToLibrary = false
                try? FileManager.default.removeItem(at: stagingDir)
                return
            }

            appendLog("Batch importing \(stagedURLs.count) IPA file(s)")
            Task {
                await processLibraryIPABatch(stagedURLs, cleanupDir: stagingDir)
            }
        case .failure(let err):
            if err is CancellationError { return }
            let nsErr = err as NSError
            libraryImportError = nsErr.localizedDescription
            appendLog("Batch library import failed: \(nsErr.localizedDescription)")
        }
    }

    private func processLibraryIPABatch(_ stagedURLs: [URL], cleanupDir: URL) async {
        defer {
            try? FileManager.default.removeItem(at: cleanupDir)
            isImportingToLibrary = false
        }

        let total = stagedURLs.count
        var importedCount = 0
        var failedCount = 0
        var insertIndex = 0

        for (index, stagedURL) in stagedURLs.enumerated() {
            libraryImportMessage = "Importing \(index + 1) of \(total)…"

            do {
                let (digest, metadata) = try await Task.detached(priority: .userInitiated) { () -> (String, IPAMetadata) in
                    guard Self.isReadableFile(at: stagedURL) else {
                        throw IPAParserError.unreadableFile
                    }
                    let digest = try IPAHasher.sha256Hex(forFileAt: stagedURL)
                    let metadata = try IPAParser.parse(ipaURL: stagedURL, alreadyScoped: true)
                    return (digest, metadata)
                }.value

                if let existing = findDuplicateLibraryItem(sha256: digest) {
                    appendLog("Batch import skipped duplicate of \(existing.appName) v\(existing.formattedVersion)")
                    continue
                }

                let itemId = UUID()
                let libraryDir = try Self.libraryDir()
                let destURL = libraryDir.appendingPathComponent("\(itemId.uuidString).ipa")
                try FileManager.default.copyItem(at: stagedURL, to: destURL)

                var iconFileName: String?
                if let icon = metadata.icon, let pngData = icon.pngData() {
                    let iconsDir = try Self.libraryIconsDir()
                    let name = "\(itemId.uuidString).png"
                    try? pngData.write(to: iconsDir.appendingPathComponent(name), options: .atomic)
                    iconFileName = name
                    libraryIconsCache[itemId] = icon
                }

                let newItem = LibraryAppItem(
                    id: itemId,
                    appName: metadata.appName,
                    bundleIdentifier: metadata.bundleIdentifier,
                    version: metadata.version,
                    buildNumber: metadata.buildNumber,
                    minimumOSVersion: metadata.minimumOSVersion,
                    compatibility: metadata.compatibility,
                    fileSizeBytes: metadata.fileSizeBytes,
                    fairPlayLabel: metadata.fairPlayStatus.displayLabel,
                    storedFileName: destURL.lastPathComponent,
                    iconFileName: iconFileName,
                    importedAt: Date(),
                    sha256: digest
                )

                importedApps.insert(newItem, at: min(insertIndex, importedApps.count))
                insertIndex += 1
                importedCount += 1
                appendLog("Batch imported: \(newItem.appName) (\(newItem.bundleIdentifier)) v\(newItem.formattedVersion)")
                refreshLibraryCatalogBadge(for: newItem.bundleIdentifier, fairPlayLabel: newItem.fairPlayLabel)
            } catch {
                failedCount += 1
                appendLog("Batch import failed for \(stagedURL.lastPathComponent): \(error.localizedDescription)")
            }
        }

        saveLibraryIndex()
        refreshLibraryInstalledStatuses()
        refreshStorageUsage()

        if importedCount > 0 {
            libraryImportMessage = failedCount > 0
                ? "Imported \(importedCount) of \(total) apps (\(failedCount) failed)"
                : "Imported \(importedCount) app\(importedCount == 1 ? "" : "s")"
        } else {
            libraryImportError = "No IPA files could be imported."
        }
    }

    @Published var pendingDuplicateImport: PendingDuplicateImport?

    private func beginLibraryImport(from sourceURL: URL, stageForInstall: Bool) {
        libraryImportMessage = nil
        libraryImportError = nil
        isImportingToLibrary = true

        Task {
            do {
                let staged = try await Task.detached(priority: .userInitiated) { () -> PendingDuplicateImport in
                    let scoped = sourceURL.startAccessingSecurityScopedResource()
                    defer {
                        if scoped {
                            sourceURL.stopAccessingSecurityScopedResource()
                        }
                    }

                    guard Self.isReadableFile(at: sourceURL) else {
                        throw IPAParserError.unreadableFile
                    }

                    let digest = try IPAHasher.sha256Hex(forFileAt: sourceURL)
                    let tempDir = FileManager.default.temporaryDirectory
                        .appendingPathComponent("AppStoreMinusImport_\(UUID().uuidString)", isDirectory: true)
                    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

                    let stagedURL = tempDir.appendingPathComponent("\(UUID().uuidString).ipa")
                    try FileManager.default.copyItem(at: sourceURL, to: stagedURL)

                    let metadata: IPAMetadata
                    do {
                        metadata = try IPAParser.parse(ipaURL: stagedURL, alreadyScoped: true)
                    } catch {
                        try? FileManager.default.removeItem(at: tempDir)
                        throw error
                    }

                    let existing = await MainActor.run {
                        self.findDuplicateLibraryItem(sha256: digest)
                    }

                    return PendingDuplicateImport(
                        existingItem: existing ?? LibraryAppItem(
                            id: UUID(),
                            appName: metadata.appName,
                            bundleIdentifier: metadata.bundleIdentifier,
                            version: metadata.version,
                            buildNumber: metadata.buildNumber,
                            minimumOSVersion: metadata.minimumOSVersion,
                            compatibility: metadata.compatibility,
                            fileSizeBytes: metadata.fileSizeBytes,
                            fairPlayLabel: metadata.fairPlayStatus.displayLabel,
                            storedFileName: "",
                            iconFileName: nil,
                            importedAt: .distantPast,
                            sha256: digest
                        ),
                        metadata: metadata,
                        sha256: digest,
                        stagedIPAURL: stagedURL,
                        stageForInstall: stageForInstall
                    )
                }.value

                let hasRealDuplicate = importedApps.contains(where: { $0.sha256 == staged.sha256 })
                if hasRealDuplicate {
                    isImportingToLibrary = false
                    pendingDuplicateImport = staged
                    appendLog("Duplicate IPA detected (sha256=\(staged.sha256.prefix(12))…) for \(staged.metadata.appName)")
                    return
                }

                try commitStagedImport(staged, replacing: nil)
            } catch {
                isImportingToLibrary = false
                libraryImportError = error.localizedDescription
                appendLog("Library import failed: \(error.localizedDescription)")
            }
        }
    }

    func confirmOverwriteDuplicateImport() {
        guard let pending = pendingDuplicateImport else { return }
        pendingDuplicateImport = nil
        isImportingToLibrary = true

        Task {
            do {
                try commitStagedImport(pending, replacing: pending.existingItem)
            } catch {
                cleanupStagedImport(pending)
                isImportingToLibrary = false
                libraryImportError = error.localizedDescription
                appendLog("Overwrite failed: \(error.localizedDescription)")
            }
        }
    }

    func cancelDuplicateImport() {
        guard let pending = pendingDuplicateImport else { return }
        pendingDuplicateImport = nil
        cleanupStagedImport(pending)
        appendLog("Cancelled duplicate import for \(pending.metadata.appName)")
    }

    private func cleanupStagedImport(_ pending: PendingDuplicateImport) {
        let dir = pending.stagedIPAURL.deletingLastPathComponent()
        try? FileManager.default.removeItem(at: dir)
    }

    private func findDuplicateLibraryItem(sha256: String) -> LibraryAppItem? {
        if let match = importedApps.first(where: { $0.sha256 == sha256 }) {
            return match
        }

        // Lazy backfill for legacy entries imported before sha256 existed
        guard let libraryDir = try? Self.libraryDir() else { return nil }
        for index in importedApps.indices where importedApps[index].sha256 == nil {
            let fileURL = libraryDir.appendingPathComponent(importedApps[index].storedFileName)
            if let computed = try? IPAHasher.sha256Hex(forFileAt: fileURL) {
                importedApps[index].sha256 = computed
                if computed == sha256 {
                    saveLibraryIndex()
                    return importedApps[index]
                }
            }
        }
        return nil
    }

    private func commitStagedImport(_ pending: PendingDuplicateImport, replacing existing: LibraryAppItem?) throws {
        defer { cleanupStagedImport(pending) }

        let itemId = UUID()
        let storedFileName = "\(itemId.uuidString).ipa"
        let libraryDir = try Self.libraryDir()
        let destURL = libraryDir.appendingPathComponent(storedFileName)

        let fm = FileManager.default
        if fm.fileExists(atPath: destURL.path) {
            try fm.removeItem(at: destURL)
        }
        try fm.copyItem(at: pending.stagedIPAURL, to: destURL)

        var iconFileName: String?
        if let icon = pending.metadata.icon, let pngData = icon.pngData() {
            let iconsDir = try Self.libraryIconsDir()
            let name = "\(itemId.uuidString).png"
            let iconURL = iconsDir.appendingPathComponent(name)
            try? pngData.write(to: iconURL, options: .atomic)
            iconFileName = name
            libraryIconsCache[itemId] = icon
        }

        if let existing {
            removeLibraryApp(existing)
        }

        let newItem = LibraryAppItem(
            id: itemId,
            appName: pending.metadata.appName,
            bundleIdentifier: pending.metadata.bundleIdentifier,
            version: pending.metadata.version,
            buildNumber: pending.metadata.buildNumber,
            minimumOSVersion: pending.metadata.minimumOSVersion,
            compatibility: pending.metadata.compatibility,
            fileSizeBytes: pending.metadata.fileSizeBytes,
            fairPlayLabel: pending.metadata.fairPlayStatus.displayLabel,
            storedFileName: destURL.lastPathComponent,
            iconFileName: iconFileName,
            importedAt: Date(),
            sha256: pending.sha256
        )

        importedApps.insert(newItem, at: 0)
        saveLibraryIndex()
        isImportingToLibrary = false
        libraryImportMessage = existing == nil
            ? "Imported \(newItem.appName) \(newItem.formattedVersion)"
            : "Overwrote \(newItem.appName) \(newItem.formattedVersion)"
        appendLog("Library \(existing == nil ? "imported" : "overwrote"): \(newItem.appName) (\(newItem.bundleIdentifier)) v\(newItem.formattedVersion)")
        refreshLibraryInstalledStatus(for: newItem)
        refreshLibraryCatalogBadge(for: newItem.bundleIdentifier, fairPlayLabel: newItem.fairPlayLabel)

        if pending.stageForInstall {
            clearSelectedIpa()
            ipaURL = destURL
            ipaMetadata = pending.metadata
            installedStatus = nil
            catalogBadge = nil
            installAction = .install
            isParsingIpa = false
            appendLog("Staged imported IPA for install: \(destURL.lastPathComponent)")
            refreshVpnStatus(reason: "ipa_import")
            checkInstalledStatusIfPossible(for: pending.metadata)
            checkAppStoreListingIfPossible(for: pending.metadata)
        }

        refreshStorageUsage()
    }

    func refreshLibraryInstalledStatuses() {
        guard pairingKind.allowsInstall,
              (pairingKind == .trollstore || pairingURL != nil) else {
            libraryCheckingIds.removeAll()
            libraryInstalledIds.removeAll()
            return
        }
        let pairingPath = pairingURL?.path ?? ""
        let items = importedApps.filter {
            !$0.bundleIdentifier.isEmpty && $0.bundleIdentifier != "Unknown"
        }
        guard !items.isEmpty else { return }

        let ids = Set(items.map(\.id))
        libraryCheckingIds.formUnion(ids)

        Task {
            var nextStatuses: [UUID: InstalledAppStatus] = [:]
            var nextActions: [UUID: InstallAction] = [:]
            var nextInstalledIds: Set<UUID> = []

            await withTaskGroup(of: (UUID, InstalledAppStatus?, InstallAction, Bool).self) { group in
                for item in items {
                    group.addTask {
                        let status = await Task.detached(priority: .utility) {
                            RustBridge.checkInstalledApp(
                                pairingPath: pairingPath,
                                bundleId: item.bundleIdentifier
                            )
                        }.value
                        let action = status.map {
                            resolveInstallAction(
                                ipaVersion: item.version,
                                ipaBuild: item.buildNumber,
                                installed: $0
                            )
                        } ?? .install
                        let matchesCurrent = matchesInstalledVersion(
                            itemVersion: item.version,
                            itemBuild: item.buildNumber,
                            status: status
                        )
                        return (item.id, status, action, matchesCurrent)
                    }
                }
                for await (id, status, action, matchesCurrent) in group {
                    if let status { nextStatuses[id] = status }
                    nextActions[id] = action
                    if matchesCurrent { nextInstalledIds.insert(id) }
                }
            }

            libraryCheckingIds.subtract(ids)
            guard !Task.isCancelled else { return }
            libraryInstalledStatuses.merge(nextStatuses) { _, new in new }
            libraryInstallActions.merge(nextActions) { _, new in new }
            libraryInstalledIds = libraryInstalledIds.subtracting(ids).union(nextInstalledIds)
        }
    }

    func refreshLibraryCatalogBadges() {
        let groups = groupedLibraryApps
        guard !groups.isEmpty else { return }

        let pending = groups.filter { group in
            !group.bundleIdentifier.isEmpty &&
            group.bundleIdentifier != "Unknown" &&
            !libraryCatalogCheckedIds.contains(group.bundleIdentifier)
        }
        guard !pending.isEmpty else { return }

        for group in pending {
            libraryCatalogCheckedIds.insert(group.bundleIdentifier)
        }

        Task {
            var updates: [String: CatalogBadge] = [:]

            await withTaskGroup(of: (String, CatalogBadge?).self) { groupTask in
                for group in pending {
                    let bundleId = group.bundleIdentifier
                    let isDecrypted = FairPlayStatus(displayLabel: group.latest.fairPlayLabel) == .decrypted
                    groupTask.addTask {
                        let missing = await AppStoreCatalogClient.isMissingFromCatalog(bundleId: bundleId)
                        guard let missing else { return (bundleId, nil) }
                        let badge: CatalogBadge? = missing ? (isDecrypted ? .decrypted : .delisted) : nil
                        return (bundleId, badge)
                    }
                }
                for await (bundleId, badge) in groupTask {
                    if let badge {
                        updates[bundleId] = badge
                    }
                }
            }

            guard !Task.isCancelled else { return }
            if !updates.isEmpty {
                libraryCatalogBadges.merge(updates) { _, new in new }
            }
        }
    }

    func refreshLibraryCatalogBadge(for bundleIdentifier: String, fairPlayLabel: String) {
        guard !bundleIdentifier.isEmpty, bundleIdentifier != "Unknown" else { return }
        let isDecrypted = FairPlayStatus(displayLabel: fairPlayLabel) == .decrypted

        Task {
            let missing = await AppStoreCatalogClient.isMissingFromCatalog(bundleId: bundleIdentifier)
            guard let missing else { return }
            if missing {
                libraryCatalogBadges[bundleIdentifier] = isDecrypted ? .decrypted : .delisted
            } else {
                libraryCatalogBadges.removeValue(forKey: bundleIdentifier)
            }
        }
    }

    fileprivate func makeExportItem(forBundleIdentifiers bundleIds: Set<String>) throws -> ExportShareItem {
        let selectedGroups = groupedLibraryApps.filter { bundleIds.contains($0.bundleIdentifier) }
        guard !selectedGroups.isEmpty else {
            throw CocoaError(.fileNoSuchFile)
        }
        let libraryDir = try Self.libraryDir()
        return try LibraryExporter.prepareExport(groups: selectedGroups, libraryDir: libraryDir)
    }

    fileprivate func makeExportItem(forVersion item: LibraryAppItem) throws -> ExportShareItem {
        let libraryDir = try Self.libraryDir()
        return try LibraryExporter.prepareSingleVersionExport(item: item, libraryDir: libraryDir)
    }

    fileprivate func cleanupExportItem(_ item: ExportShareItem) {
        if let dir = item.cleanupDirectory {
            try? FileManager.default.removeItem(at: dir)
        }
        refreshStorageUsage()
    }

    func refreshLibraryInstalledStatus(for item: LibraryAppItem) {
        guard pairingKind.allowsInstall,
              (pairingKind == .trollstore || pairingURL != nil),
              !item.bundleIdentifier.isEmpty,
              item.bundleIdentifier != "Unknown"
        else {
            return
        }
        let pairingPath = pairingURL?.path ?? ""

        let itemId = item.id
        let bundleId = item.bundleIdentifier
        let ipaVersion = item.version
        let ipaBuild = item.buildNumber
        libraryCheckingIds.insert(itemId)

        Task {
            defer { libraryCheckingIds.remove(itemId) }
            let status = await Task.detached(priority: .userInitiated) {
                RustBridge.checkInstalledApp(pairingPath: pairingPath, bundleId: bundleId)
            }.value

            guard importedApps.contains(where: { $0.id == itemId }) else { return }

            if let status {
                libraryInstalledStatuses[itemId] = status
                libraryInstallActions[itemId] = resolveInstallAction(
                    ipaVersion: ipaVersion,
                    ipaBuild: ipaBuild,
                    installed: status
                )
            } else {
                libraryInstallActions[itemId] = .install
            }
        }
    }

    func installLibraryApp(_ item: LibraryAppItem) async {
        libraryImportError = nil
        libraryImportMessage = nil

        guard pairingKind.allowsInstall,
              (pairingKind == .trollstore || pairingURL != nil) else {
            let msg = "Cannot install \(item.appName): Remote Pairing is required."
            libraryImportError = msg
            appendLibraryInstallLog(msg)
            appendLog(msg)
            return
        }

        guard libraryInstallingId == nil else { return }
        libraryProgressResetTask?.cancel()

        let ipaFileURL: URL
        do {
            ipaFileURL = try Self.libraryDir().appendingPathComponent(item.storedFileName)
        } catch {
            let msg = "Failed to resolve library IPA path: \(error.localizedDescription)"
            libraryImportError = msg
            appendLibraryInstallLog(msg)
            appendLog(msg)
            return
        }

        guard Self.isReadableFile(at: ipaFileURL) else {
            let msg = "Stored IPA for \(item.appName) is missing or unreadable."
            libraryImportError = msg
            appendLibraryInstallLog(msg)
            appendLog(msg)
            return
        }

        let action = libraryInstallActions[item.id] ?? .install
        libraryInstallingId = item.id
        libraryInstalledIds.remove(item.id)
        libraryInstallProgress = 0
        clearLibraryInstallLog()

        let startLine = "Starting \(action.buttonTitle.lowercased()) for \(item.appName) (\(item.bundleIdentifier)) v\(item.formattedVersion)…"
        appendLibraryInstallLog(startLine)
        appendLog(startLine)

        let pairingPath = pairingURL?.path ?? ""
        let ipaPath = ipaFileURL.path
        let viewModel = self

        let code: Int32 = await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let result = RustBridge.install(
                    pairingPath: pairingPath,
                    ipaPath: ipaPath
                ) { pct, msg in
                    if let msg, !msg.isEmpty {
                        viewModel.enqueueLibraryInstallLog(msg, mirrorToMainLog: true)
                    }
                    if pct >= 0 {
                        Task { @MainActor in
                            if viewModel.libraryInstallProgress != pct {
                                viewModel.libraryInstallProgress = pct
                            }
                        }
                    }
                }
                cont.resume(returning: result)
            }
        }

        libraryInstallingId = nil
        if code == 0 {
            libraryInstalledIds.insert(item.id)
            libraryInstallProgress = 100
            let doneLine = "Installed \(item.appName) \(item.formattedVersion) successfully."
            libraryImportMessage = doneLine
            appendLibraryInstallLog(doneLine)
            appendLog("Success.")
            flushLogBuffers()
            refreshLibraryInstalledStatuses()
        } else {
            let failLine = "Install failed for \(item.appName) with code \(code)."
            libraryImportError = failLine
            appendLibraryInstallLog(failLine)
            appendLog("Failed with code \(code).")
            flushLogBuffers()
        }
        scheduleLibraryProgressReset()
    }

    private func scheduleLibraryProgressReset(afterNanoseconds delay: UInt64 = 3_000_000_000) {
        libraryProgressResetTask?.cancel()
        libraryProgressResetTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: delay)
            guard !Task.isCancelled, let self else { return }
            if self.libraryInstallingId == nil {
                self.libraryInstallProgress = 0
            }
        }
    }

    private func appendLibraryInstallLog(_ line: String) {
        enqueueLibraryInstallLog(line, mirrorToMainLog: false)
    }

    func libraryIcon(for item: LibraryAppItem) -> UIImage? {
        if let cached = libraryIconsCache[item.id] {
            return cached
        }
        guard let iconFileName = item.iconFileName,
              let iconsDir = try? Self.libraryIconsDir()
        else {
            return nil
        }
        let iconURL = iconsDir.appendingPathComponent(iconFileName)
        guard let data = try? Data(contentsOf: iconURL),
              let image = UIImage(data: data)
        else {
            return nil
        }
        libraryIconsCache[item.id] = image
        return image
    }

    func removeLibraryApp(_ item: LibraryAppItem) {
        let fm = FileManager.default
        if let libraryDir = try? Self.libraryDir() {
            try? fm.removeItem(at: libraryDir.appendingPathComponent(item.storedFileName))
        }
        if let iconFileName = item.iconFileName, let iconsDir = try? Self.libraryIconsDir() {
            try? fm.removeItem(at: iconsDir.appendingPathComponent(iconFileName))
        }
        libraryIconsCache.removeValue(forKey: item.id)
        libraryInstalledStatuses.removeValue(forKey: item.id)
        libraryInstallActions.removeValue(forKey: item.id)
        libraryInstalledIds.remove(item.id)

        importedApps.removeAll(where: { $0.id == item.id })
        saveLibraryIndex()
    }

    func removeLibraryGroup(bundleIdentifier: String) {
        removeLibraryGroups(bundleIdentifiers: [bundleIdentifier])
    }

    func removeLibraryGroups(bundleIdentifiers: Set<String>) {
        guard !bundleIdentifiers.isEmpty else { return }

        let itemsToRemove = importedApps.filter { bundleIdentifiers.contains($0.bundleIdentifier) }
        guard !itemsToRemove.isEmpty else { return }

        let fm = FileManager.default
        let libraryDir = try? Self.libraryDir()
        let iconsDir = try? Self.libraryIconsDir()
        let idsToRemove = Set(itemsToRemove.map(\.id))

        for item in itemsToRemove {
            if let libraryDir {
                try? fm.removeItem(at: libraryDir.appendingPathComponent(item.storedFileName))
            }
            if let iconFileName = item.iconFileName, let iconsDir {
                try? fm.removeItem(at: iconsDir.appendingPathComponent(iconFileName))
            }
            libraryIconsCache.removeValue(forKey: item.id)
            libraryInstalledStatuses.removeValue(forKey: item.id)
            libraryInstallActions.removeValue(forKey: item.id)
            libraryInstalledIds.remove(item.id)
        }

        importedApps.removeAll { idsToRemove.contains($0.id) }
        for bundleId in bundleIdentifiers {
            libraryCatalogBadges.removeValue(forKey: bundleId)
            libraryCatalogCheckedIds.remove(bundleId)
        }
        saveLibraryIndex()
    }

    private func loadLibraryIndex() {
        guard let indexURL = try? Self.libraryIndexURL(),
              FileManager.default.fileExists(atPath: indexURL.path),
              let data = try? Data(contentsOf: indexURL),
              let decoded = try? JSONDecoder().decode([LibraryAppItem].self, from: data)
        else {
            return
        }
        importedApps = decoded
    }

    private func saveLibraryIndex() {
        guard let indexURL = try? Self.libraryIndexURL(),
              let data = try? JSONEncoder().encode(importedApps)
        else {
            return
        }
        try? data.write(to: indexURL, options: .atomic)
    }

    private func parseSelectedIpa(at url: URL, alreadyScoped: Bool) {
        isParsingIpa = true
        ipaMetadata = nil
        installedStatus = nil
        catalogBadge = nil
        installAction = .install

        Task {
            do {
                let parsed = try await Task.detached(priority: .userInitiated) {
                    try IPAParser.parse(ipaURL: url, alreadyScoped: alreadyScoped)
                }.value

                guard self.ipaURL == url else { return }
                self.ipaMetadata = parsed
                self.isParsingIpa = false
                self.appendLog("Parsed IPA: \(parsed.appName) (\(parsed.bundleIdentifier)) v\(parsed.formattedVersion) • \(parsed.formattedMinOS) • \(parsed.fairPlayStatus.displayLabel)")
                self.checkInstalledStatusIfPossible(for: parsed)
                self.checkAppStoreListingIfPossible(for: parsed)
            } catch {
                guard self.ipaURL == url else { return }
                self.isParsingIpa = false
                self.appendLog("Could not parse IPA metadata: \(error.localizedDescription)")
            }
        }
    }

    private func checkAppStoreListingIfPossible(for metadata: IPAMetadata) {
        delistedLookupTask?.cancel()
        catalogBadge = nil

        let targetURL = ipaURL
        let bundleId = metadata.bundleIdentifier
        guard !bundleId.isEmpty, bundleId != "Unknown" else { return }

        delistedLookupTask = Task {
            let missingFromCatalog = await Task.detached(priority: .utility) {
                await AppStoreCatalogClient.isMissingFromCatalog(bundleId: bundleId)
            }.value

            guard !Task.isCancelled, self.ipaURL == targetURL else { return }
            if let missingFromCatalog {
                if missingFromCatalog {
                    let badge: CatalogBadge = (metadata.fairPlayStatus == .decrypted) ? .decrypted : .delisted
                    self.catalogBadge = badge
                    self.appendLog("App Store lookup: no listing found for \(bundleId) → \(badge.title).")
                } else {
                    self.catalogBadge = nil
                }
            }
        }
    }

    private func checkInstalledStatusIfPossible(for metadata: IPAMetadata) {
        installedStatus = nil
        installAction = .install
        isInstalled = false

        guard pairingKind.allowsInstall,
              (pairingKind == .trollstore || pairingURL != nil),
              !metadata.bundleIdentifier.isEmpty,
              metadata.bundleIdentifier != "Unknown"
        else {
            return
        }
        let pairingPath = pairingURL?.path ?? ""

        let targetURL = ipaURL
        let bundleId = metadata.bundleIdentifier
        isCheckingInstalled = true

        Task {
            let status = await Task.detached(priority: .userInitiated) {
                RustBridge.checkInstalledApp(pairingPath: pairingPath, bundleId: bundleId)
            }.value

            guard self.ipaURL == targetURL else { return }
            self.isCheckingInstalled = false

            guard let status else {
                self.appendLog("Could not query device (tunnel inactive or unreachable); defaulting to Install.")
                self.installAction = .install
                return
            }

            self.installedStatus = status
            let action = resolveInstallAction(
                ipaVersion: metadata.version,
                ipaBuild: metadata.buildNumber,
                installed: status
            )
            self.installAction = action
            self.isInstalled = matchesInstalledVersion(
                itemVersion: metadata.version,
                itemBuild: metadata.buildNumber,
                status: status
            )

            if status.installed {
                self.appendLog("App already installed (v\(status.short_version) (\(status.build_version))) → Action: \(action.buttonTitle)")
            } else {
                self.appendLog("App not installed on device → Action: \(action.buttonTitle)")
            }
        }
    }

    func install() async {
        guard pairingKind.allowsInstall,
              (pairingKind == .trollstore || pairingURL != nil),
              let ipa = ipaURL else {
            logEvent("Install guard failed: kind=\(pairingKind), pairing=\(pairingURL?.path ?? "nil"), ipa=\(ipaURL?.path ?? "nil")")
            return
        }

        if !Self.isReadableFile(at: ipa) {
            appendLog("IPA is no longer accessible (\(ipa.lastPathComponent)); clearing selection.")
            clearSelectedIpa()
            return
        }

        isInstalling = true
        isInstalled = false
        progress = 0
        appendLog("Starting \(installAction.buttonTitle.lowercased())…")

        let pairingPath = pairingURL?.path ?? ""
        let ipaPath = ipa.path
        let viewModel = self

        let code: Int32 = await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let result = RustBridge.install(
                    pairingPath: pairingPath,
                    ipaPath: ipaPath
                ) { pct, msg in
                    if let msg, !msg.isEmpty {
                        viewModel.enqueueLog(msg)
                    }
                    if pct >= 0 {
                        Task { @MainActor in
                            if viewModel.progress != pct {
                                viewModel.progress = pct
                            }
                        }
                    }
                }
                cont.resume(returning: result)
            }
        }

        isInstalling = false
        if code == 0 {
            isInstalled = true
            appendLog("Success.")
            flushLogBuffers()
        } else {
            appendLog("Failed with code \(code).")
            flushLogBuffers()
            if code == -20 || !Self.isReadableFile(at: ipa) {
                appendLog("Clearing stale IPA selection: \(ipa.lastPathComponent)")
                flushLogBuffers()
                clearSelectedIpa()
            }
        }
    }

    func clearSelectedIpa() {
        delistedLookupTask?.cancel()
        delistedLookupTask = nil

        if hasActiveIpaSecurityScope, let current = ipaURL {
            current.stopAccessingSecurityScopedResource()
            hasActiveIpaSecurityScope = false
        }
        ipaURL = nil
        ipaMetadata = nil
        installedStatus = nil
        catalogBadge = nil
        installAction = .install
        isParsingIpa = false
        isCheckingInstalled = false
        isInstalled = false
    }

    nonisolated private static func isReadableFile(at url: URL) -> Bool {
        let fm = FileManager.default
        var coordError: NSError?
        var readable = false

        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(readingItemAt: url, options: .withoutChanges, error: &coordError) { targetURL in
            guard fm.fileExists(atPath: targetURL.path), fm.isReadableFile(atPath: targetURL.path) else {
                return
            }
            if let handle = try? FileHandle(forReadingFrom: targetURL) {
                try? handle.close()
                readable = true
            }
        }

        return coordError == nil && readable
    }

    nonisolated func enqueueLog(_ line: String) {
        logBufferLock.lock()
        pendingMainLogLines.append(line)
        logBufferLock.unlock()

        Task { @MainActor [weak self] in
            self?.scheduleLogFlush()
        }
    }

    nonisolated func enqueueLibraryInstallLog(_ line: String, mirrorToMainLog: Bool = true) {
        logBufferLock.lock()
        pendingLibraryLogLines.append(line)
        if mirrorToMainLog {
            pendingMainLogLines.append(line)
        }
        logBufferLock.unlock()

        Task { @MainActor [weak self] in
            self?.scheduleLogFlush()
        }
    }

    private func scheduleLogFlush() {
        guard logFlushTask == nil else { return }
        logFlushTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 180_000_000)
            guard let self else { return }
            self.flushLogBuffers()
        }
    }

    func flushLogBuffers() {
        logFlushTask?.cancel()
        logFlushTask = nil

        logBufferLock.lock()
        let mainBatch = pendingMainLogLines
        pendingMainLogLines.removeAll(keepingCapacity: true)
        let libraryBatch = pendingLibraryLogLines
        pendingLibraryLogLines.removeAll(keepingCapacity: true)
        logBufferLock.unlock()

        if !mainBatch.isEmpty {
            log += mainBatch.joined(separator: "\n") + "\n"
        }
        if !libraryBatch.isEmpty {
            libraryInstallLog += libraryBatch.joined(separator: "\n") + "\n"
        }
    }

    func clearLibraryInstallLog() {
        logBufferLock.lock()
        pendingLibraryLogLines.removeAll(keepingCapacity: true)
        logBufferLock.unlock()
        libraryInstallLog = ""
    }

    struct CacheClearReport: Sendable {
        let removedCount: Int
        let failedItems: [String]
        let freedBytes: Int64
    }

    // MARK: - Storage Management

    func refreshStorageUsage() {
        Task {
            let (cache, temp) = await Task.detached(priority: .utility) {
                (Self.computeDirectoryBytes(at: Self.cachesDirectory),
                 Self.computeDirectoryBytes(at: FileManager.default.temporaryDirectory))
            }.value
            guard !Task.isCancelled else { return }
            cacheBytes = cache
            tempBytes = temp
        }
    }

    func clearCacheFiles() {
        clearStorage(at: Self.cachesDirectory, label: "cache")
    }

    func clearTempFiles() {
        clearStorage(at: FileManager.default.temporaryDirectory, label: "temporary files")
    }

    private func clearStorage(at directory: URL?, label: String) {
        guard !isClearingCache, let directory else { return }
        isClearingCache = true
        cacheClearError = nil

        Task {
            let report = await Task.detached(priority: .userInitiated) { () -> CacheClearReport in
                let before = Self.computeDirectoryBytes(at: directory)
                let result = Self.removeContents(of: directory)
                let after = Self.computeDirectoryBytes(at: directory)
                return CacheClearReport(
                    removedCount: result.removedCount,
                    failedItems: result.failures,
                    freedBytes: max(0, before - after)
                )
            }.value

            isClearingCache = false
            let freedText = ByteCountFormatter.string(fromByteCount: report.freedBytes, countStyle: .file)

            if report.failedItems.isEmpty {
                appendLog("Cleared \(label) (\(report.removedCount) items, freed \(freedText)).")
            } else {
                let sample = report.failedItems.prefix(3).joined(separator: "; ")
                let suffix = report.failedItems.count > 3 ? " (+\(report.failedItems.count - 3) more)" : ""
                let message = "Partial clear of \(label): \(report.failedItems.count) item(s) could not be removed (\(sample)\(suffix))."
                cacheClearError = message
                appendLog(message)
            }

            refreshStorageUsage()
        }
    }

    nonisolated private static var cachesDirectory: URL? {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
    }

    nonisolated private static func computeDirectoryBytes(at directory: URL?) -> Int64 {
        guard let directory else { return 0 }
        let fm = FileManager.default
        var total: Int64 = 0

        guard let enumerator = fm.enumerator(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .fileAllocatedSizeKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else { return 0 }

        for case let fileURL as URL in enumerator {
            guard let values = try? fileURL.resourceValues(
                forKeys: [.isRegularFileKey, .fileAllocatedSizeKey, .fileSizeKey]
            ), values.isRegularFile == true else { continue }
            let size = values.fileAllocatedSize ?? values.fileSize ?? 0
            total += Int64(size)
        }
        return total
    }

    nonisolated private static func removeContents(of directory: URL) -> (removedCount: Int, failures: [String]) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: []
        ) else {
            return (0, ["\(directory.lastPathComponent) (could not list contents)"])
        }

        var removed = 0
        var failures: [String] = []

        for entry in entries {
            do {
                try removeItemForce(at: entry)
                removed += 1
            } catch {
                let nsErr = error as NSError
                if nsErr.code == NSFileNoSuchFileError {
                    removed += 1
                    continue
                }
                failures.append("\(entry.lastPathComponent) [\(nsErr.domain) \(nsErr.code): \(nsErr.localizedDescription)]")
            }
        }

        return (removed, failures)
    }

    nonisolated private static func removeItemForce(at url: URL) throws {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        if fm.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue {
            if let children = try? fm.contentsOfDirectory(
                at: url,
                includingPropertiesForKeys: nil,
                options: []
            ) {
                for child in children {
                    try? removeItemForce(at: child)
                }
            }
        }

        try? fm.setAttributes([.immutable: false], ofItemAtPath: url.path)

        do {
            try fm.removeItem(at: url)
        } catch {
            var coordError: NSError?
            var deleteError: Error?
            let coordinator = NSFileCoordinator(filePresenter: nil)
            coordinator.coordinate(writingItemAt: url, options: .forDeleting, error: &coordError) { target in
                do {
                    try fm.removeItem(at: target)
                } catch {
                    deleteError = error
                }
            }
            if let coordError { throw coordError }
            if let deleteError { throw deleteError }
        }
    }

    private func appendLog(_ line: String) {
        enqueueLog(line)
    }

    nonisolated private static func appSupportDir() throws -> URL {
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

    nonisolated private static func libraryDir() throws -> URL {
        let dir = try appSupportDir().appendingPathComponent("Library", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    nonisolated private static func libraryIconsDir() throws -> URL {
        let dir = try libraryDir().appendingPathComponent("Icons", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    nonisolated private static func libraryIndexURL() throws -> URL {
        try libraryDir().appendingPathComponent("library.json")
    }

    nonisolated private static func persistedPairingURL() -> URL? {
        try? appSupportDir().appendingPathComponent("device.mobiledevicepairing")
    }

    private static func copyToAppSupport(
        _ src: URL,
        name: String,
        log: (String) -> Void
    ) throws -> URL {
        let dest = try appSupportDir().appendingPathComponent(name)
        let fm = FileManager.default
        if fm.fileExists(atPath: dest.path) {
            try fm.removeItem(at: dest)
        }
        let scoped = src.startAccessingSecurityScopedResource()
        defer {
            if scoped {
                src.stopAccessingSecurityScopedResource()
            }
        }
        try fm.copyItem(at: src, to: dest)
        return dest
    }
}
