import Cocoa
import IOKit
import DiskArbitration
import ServiceManagement

// MARK: - Theme

enum Theme {
    static let bgGraphite = NSColor(srgbRed: 0.075, green: 0.088, blue: 0.112, alpha: 0.98)
    static let cardBg = NSColor(srgbRed: 0.112, green: 0.132, blue: 0.168, alpha: 1.0)
    static let cardHoverBg = NSColor(srgbRed: 0.148, green: 0.174, blue: 0.220, alpha: 1.0)
    static let cardBorder = NSColor(srgbRed: 0.175, green: 0.208, blue: 0.265, alpha: 1.0)
    static let divider = NSColor(srgbRed: 0.16, green: 0.19, blue: 0.24, alpha: 1.0)
    static let trackBg = NSColor(srgbRed: 0.19, green: 0.225, blue: 0.285, alpha: 0.75)
    static let iceBlue = NSColor(srgbRed: 0.42, green: 0.83, blue: 1.0, alpha: 1.0)
    static let iceBlueFill = NSColor(srgbRed: 0.42, green: 0.83, blue: 1.0, alpha: 0.14)
    static let iceBlueBorder = NSColor(srgbRed: 0.42, green: 0.83, blue: 1.0, alpha: 0.32)
    static let warnFill = NSColor(srgbRed: 1.0, green: 0.58, blue: 0.32, alpha: 0.95)
    static let fsFill = NSColor(srgbRed: 0.50, green: 0.58, blue: 0.70, alpha: 0.16)
    static let powerFill = NSColor(srgbRed: 0.55, green: 0.64, blue: 0.76, alpha: 0.16)
    static let textPrimary = NSColor(srgbRed: 0.94, green: 0.96, blue: 0.98, alpha: 1.0)
    static let textSecondary = NSColor(srgbRed: 0.56, green: 0.62, blue: 0.71, alpha: 1.0)
}

// MARK: - Models

struct ExternalDisk: Equatable {
    let url: URL
    let name: String
    let fsType: String?
    let capacityText: String
    let usedRatio: Double?
    let usbEntryID: UInt64?
    let bsdBaseName: String?
    let deviceVendor: String?
    let deviceModel: String?
    var speedBadge: String?
    var powerText: String?
}

struct USBDeviceInfo: Equatable {
    let id: UInt64
    let name: String
    let vendor: String?
    let speedBadge: String
    let powerText: String?
    let bsdBaseNames: Set<String>
}

// MARK: - Single Instance Guard

func ensureSingleInstance() {
    let bundleID = Bundle.main.bundleIdentifier ?? "com.skyeso.portgec"
    let currentPID = ProcessInfo.processInfo.processIdentifier
    let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
        .filter { $0.processIdentifier != currentPID }
    if !others.isEmpty {
        exit(0)
    }
}

// MARK: - Hardware Scanner (Zero Polling)

enum HardwareScanner {
    private static let internalTokens = [
        "root hub", "simulation", "vhci", "facetime", "bluetooth",
        "apple internal", "ibridge", "touch bar", "ambient light",
        "apple t2", "t2 bus", "headset"
    ]

    static func fetchHardwareSnapshot() -> (disks: [ExternalDisk], nonDiskUSBDevices: [USBDeviceInfo]) {
        var disks = fetchExternalDisks()
        let allUSB = fetchExternalUSBDevices()
        var matchedUSBIDs = Set<UInt64>()

        for i in disks.indices {
            let disk = disks[i]
            var matched: USBDeviceInfo?

            if let uid = disk.usbEntryID, let dev = allUSB.first(where: { $0.id == uid }) {
                matched = dev
            } else if let bsd = disk.bsdBaseName, let dev = allUSB.first(where: { $0.bsdBaseNames.contains(bsd) }) {
                matched = dev
            } else if let model = disk.deviceModel?.lowercased(), !model.isEmpty {
                let vendor = disk.deviceVendor?.lowercased() ?? ""
                matched = allUSB.first(where: { dev in
                    let dName = dev.name.lowercased()
                    let dVendor = dev.vendor?.lowercased() ?? ""
                    let modelHit = dName.contains(model) || model.contains(dName)
                    if modelHit { return true }
                    if !vendor.isEmpty, !dVendor.isEmpty, (dVendor.contains(vendor) || vendor.contains(dVendor)),
                       model.split(separator: " ").contains(where: { $0.count >= 3 && dName.contains($0) }) {
                        return true
                    }
                    return false
                })
            }

            if let dev = matched {
                disks[i].speedBadge = dev.speedBadge
                disks[i].powerText = dev.powerText
                matchedUSBIDs.insert(dev.id)
            }
        }

        let diskBSDs = Set(disks.compactMap(\.bsdBaseName))
        let nonDiskDevices = allUSB.filter { dev in
            if matchedUSBIDs.contains(dev.id) { return false }
            if !dev.bsdBaseNames.isDisjoint(with: diskBSDs) { return false }
            return true
        }
        return (disks, nonDiskDevices)
    }

    static func fetchExternalDisks() -> [ExternalDisk] {
        let keys: [URLResourceKey] = [
            .volumeNameKey,
            .volumeIsInternalKey,
            .volumeIsRemovableKey,
            .volumeIsEjectableKey,
            .volumeTotalCapacityKey,
            .volumeAvailableCapacityForImportantUsageKey,
            .volumeAvailableCapacityKey,
            .volumeLocalizedFormatDescriptionKey
        ]
        guard let urls = FileManager.default.mountedVolumeURLs(
            includingResourceValuesForKeys: keys,
            options: [.skipHiddenVolumes]
        ) else { return [] }

        let formatter = ByteCountFormatter()
        formatter.countStyle = .file
        formatter.allowsNonnumericFormatting = false

        let daSession = DASessionCreate(kCFAllocatorDefault)

        var result: [ExternalDisk] = []
        for url in urls {
            let path = url.path
            if path == "/" || path.hasPrefix("/System/") { continue }
            guard let vals = try? url.resourceValues(forKeys: Set(keys)) else { continue }

            let daInfo = resolveDADiskDetails(for: url, session: daSession)
            if daInfo.isNetwork || daInfo.isDiskImage { continue }

            let isExternal = (vals.volumeIsInternal == false) || (daInfo.isInternal == false)
            let isSDOrRemovable = (vals.volumeIsRemovable == true && vals.volumeIsInternal != true && daInfo.isInternal != true)
            guard isExternal || isSDOrRemovable else { continue }

            let name = vals.volumeName ?? url.lastPathComponent
            let total = Int64(vals.volumeTotalCapacity ?? 0)
            let availImportant = vals.volumeAvailableCapacityForImportantUsage ?? 0
            let availStandard = Int64(vals.volumeAvailableCapacity ?? 0)
            let free = min(total, max(0, availImportant > 0 ? availImportant : availStandard))

            let capText: String
            let usedRatio: Double?
            if total > 0 {
                let used = max(0, total - free)
                let freeStr = formatter.string(fromByteCount: free)
                let totalStr = formatter.string(fromByteCount: total)
                capText = "\(freeStr) / \(totalStr)"
                usedRatio = min(1.0, max(0.0, Double(used) / Double(total)))
            } else {
                capText = "Harici Birim"
                usedRatio = nil
            }

            let fsBadge = resolveFilesystemBadge(for: url, localizedDesc: vals.volumeLocalizedFormatDescription, daKind: daInfo.volumeKind)

            result.append(ExternalDisk(
                url: url,
                name: name,
                fsType: fsBadge,
                capacityText: capText,
                usedRatio: usedRatio,
                usbEntryID: daInfo.usbEntryID,
                bsdBaseName: daInfo.bsdBaseName,
                deviceVendor: daInfo.vendor,
                deviceModel: daInfo.model,
                speedBadge: nil,
                powerText: nil
            ))
        }
        return result.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private struct DADiskDetails {
        var usbEntryID: UInt64?
        var bsdBaseName: String?
        var vendor: String?
        var model: String?
        var volumeKind: String?
        var isInternal: Bool?
        var isNetwork = false
        var isDiskImage = false
    }

    private static func stripWholeDiskBSD(_ bsd: String) -> String {
        guard bsd.hasPrefix("disk") else { return bsd }
        let rest = bsd.dropFirst(4)
        let digits = rest.prefix(while: { $0.isNumber })
        return digits.isEmpty ? bsd : "disk\(digits)"
    }

    private static func resolveDADiskDetails(for url: URL, session: DASession?) -> DADiskDetails {
        var info = DADiskDetails()
        guard let session,
              let disk = DADiskCreateFromVolumePath(kCFAllocatorDefault, session, url as CFURL) else {
            return info
        }

        if let bsdPtr = DADiskGetBSDName(disk) {
            info.bsdBaseName = stripWholeDiskBSD(String(cString: bsdPtr))
        }

        if let desc = DADiskCopyDescription(disk) as? [String: Any] {
            info.vendor = (desc[kDADiskDescriptionDeviceVendorKey as String] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            info.model = (desc[kDADiskDescriptionDeviceModelKey as String] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            info.volumeKind = desc[kDADiskDescriptionVolumeKindKey as String] as? String
            info.isInternal = desc[kDADiskDescriptionDeviceInternalKey as String] as? Bool
            info.isNetwork = (desc[kDADiskDescriptionVolumeNetworkKey as String] as? Bool) == true
            if let model = info.model?.lowercased(), model == "disk image" {
                info.isDiskImage = true
            }
            if let proto = (desc[kDADiskDescriptionDeviceProtocolKey as String] as? String)?.lowercased(),
               proto == "virtual interface" {
                info.isDiskImage = true
            }
        }

        info.usbEntryID = findAncestorUSBEntryID(startingAt: DADiskCopyIOMedia(disk))
        if info.usbEntryID == nil,
           let whole = DADiskCopyWholeDisk(disk) {
            if info.bsdBaseName == nil, let bsdPtr = DADiskGetBSDName(whole) {
                info.bsdBaseName = stripWholeDiskBSD(String(cString: bsdPtr))
            }
            info.usbEntryID = findAncestorUSBEntryID(startingAt: DADiskCopyIOMedia(whole))
        }
        return info
    }

    private static func findAncestorUSBEntryID(startingAt media: io_service_t) -> UInt64? {
        var current = media
        guard current != 0 else { return nil }
        var fallbackUSBDeviceID: UInt64?
        while true {
            if IOObjectConformsTo(current, "IOUSBHostDevice") != 0 {
                var entryID: UInt64 = 0
                if IORegistryEntryGetRegistryEntryID(current, &entryID) == KERN_SUCCESS {
                    IOObjectRelease(current)
                    return entryID
                }
            } else if fallbackUSBDeviceID == nil, IOObjectConformsTo(current, "IOUSBDevice") != 0 {
                var entryID: UInt64 = 0
                if IORegistryEntryGetRegistryEntryID(current, &entryID) == KERN_SUCCESS {
                    fallbackUSBDeviceID = entryID
                }
            }
            var parent: io_registry_entry_t = 0
            let kr = IORegistryEntryGetParentEntry(current, kIOServicePlane, &parent)
            IOObjectRelease(current)
            guard kr == KERN_SUCCESS, parent != 0 else { break }
            current = parent
        }
        return fallbackUSBDeviceID
    }

    private static func collectChildDiskBSDNames(for service: io_registry_entry_t) -> Set<String> {
        var names = Set<String>()
        var stack: [io_registry_entry_t] = []

        var childIter: io_iterator_t = 0
        if IORegistryEntryGetChildIterator(service, kIOServicePlane, &childIter) == KERN_SUCCESS, childIter != 0 {
            while case let c = IOIteratorNext(childIter), c != 0 {
                stack.append(c)
            }
            IOObjectRelease(childIter)
        }

        while let node = stack.popLast() {
            defer { IOObjectRelease(node) }
            if IOObjectConformsTo(node, "IOUSBHostDevice") != 0 { continue }

            if let bsdCF = IORegistryEntryCreateCFProperty(node, "BSD Name" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String,
               bsdCF.hasPrefix("disk") {
                names.insert(stripWholeDiskBSD(bsdCF))
            }

            var subIter: io_iterator_t = 0
            if IORegistryEntryGetChildIterator(node, kIOServicePlane, &subIter) == KERN_SUCCESS, subIter != 0 {
                while case let sub = IOIteratorNext(subIter), sub != 0 {
                    stack.append(sub)
                }
                IOObjectRelease(subIter)
            }
        }
        return names
    }

    private static func resolveFilesystemBadge(for url: URL, localizedDesc: String?, daKind: String?) -> String? {
        var raw = ""
        var st = statfs()
        if url.path.withCString({ statfs($0, &st) }) == 0 {
            raw = withUnsafePointer(to: &st.f_fstypename) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(MFSTYPENAMELEN)) {
                    String(cString: $0)
                }
            }
        }
        let token = [raw, daKind ?? "", localizedDesc ?? ""]
            .joined(separator: " ")
            .lowercased()

        if token.contains("apfs") { return "APFS" }
        if token.contains("exfat") { return "exFAT" }
        if token.contains("ntfs") { return "NTFS" }
        if token.contains("fat32") || token.contains("ms-dos (fat32)") { return "FAT32" }
        if token.contains("fat16") { return "FAT16" }
        if token.contains("msdos") || token.contains("ms-dos") || token.contains("fat") {
            return "FAT32"
        }
        if token.contains("hfs") || token.contains("mac os extended") { return "HFS+" }
        if token.contains("udf") { return "UDF" }
        if token.contains("cd9660") || token.contains("iso") { return "ISO" }
        if !raw.isEmpty { return raw.uppercased() }
        return nil
    }

    static func fetchExternalUSBDevices() -> [USBDeviceInfo] {
        var iterator: io_iterator_t = 0
        guard let matching = IOServiceMatching("IOUSBHostDevice"),
              IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator) == KERN_SUCCESS else {
            return []
        }
        defer { IOObjectRelease(iterator) }

        var devices: [USBDeviceInfo] = []
        while case let service = IOIteratorNext(iterator), service != 0 {
            defer { IOObjectRelease(service) }

            var propsRef: Unmanaged<CFMutableDictionary>?
            guard IORegistryEntryCreateCFProperties(service, &propsRef, kCFAllocatorDefault, 0) == KERN_SUCCESS,
                  let props = propsRef?.takeRetainedValue() as? [String: Any] else {
                continue
            }

            if (props["Built-In"] as? Bool) == true { continue }
            if (props["AppleInternal"] as? Bool) == true { continue }
            if (props["UsbBuiltIn"] as? Bool) == true { continue }

            var nameBuf = [CChar](repeating: 0, count: 128)
            let regName: String = nameBuf.withUnsafeMutableBufferPointer { ptr in
                guard let base = ptr.baseAddress,
                      IORegistryEntryGetName(service, base) == KERN_SUCCESS else { return "" }
                return String(cString: base)
            }

            let rawName = (props["kUSBProductString"] as? String)
                ?? (props["USB Product Name"] as? String)
                ?? regName
            let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
            if name.isEmpty { continue }

            let lowerName = name.lowercased()
            if internalTokens.contains(where: { lowerName.contains($0) }) { continue }

            if let devClass = props["bDeviceClass"] as? Int, devClass == 9,
               let locID = props["locationID"] as? Int, (locID & 0x00ff_ffff) == 0 {
                continue
            }

            let rawVendor = ((props["kUSBVendorString"] as? String) ?? (props["USB Vendor Name"] as? String))?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let vendor: String?
            if let v = rawVendor, !v.isEmpty, !lowerName.hasPrefix(v.lowercased()) {
                vendor = v
            } else {
                vendor = nil
            }

            var entryID: UInt64 = 0
            IORegistryEntryGetRegistryEntryID(service, &entryID)

            let speedBadge = resolveSpeedBadge(props: props)
            let powerText = resolvePowerText(props: props)
            let isHub = (props["bDeviceClass"] as? Int) == 9
            let bsdNames = isHub ? Set<String>() : collectChildDiskBSDNames(for: service)

            devices.append(USBDeviceInfo(
                id: entryID,
                name: name,
                vendor: vendor,
                speedBadge: speedBadge,
                powerText: powerText,
                bsdBaseNames: bsdNames
            ))
        }

        return devices.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private static func resolveSpeedBadge(props: [String: Any]) -> String {
        let bcdUSB = (props["bcdUSB"] as? Int) ?? 0
        let devSpeed: Int?
        if let s = props["Device Speed"] as? Int {
            devSpeed = s
        } else if let usbSpeed = props["USBSpeed"] as? Int, usbSpeed > 0 {
            devSpeed = usbSpeed - 1
        } else {
            devSpeed = nil
        }

        if bcdUSB >= 0x0400, (devSpeed ?? 4) >= 3 {
            return "USB4 • 40 Gbps"
        }

        if let s = devSpeed {
            switch s {
            case 0: return "USB 1.1 • 1.5 Mbps"
            case 1: return "USB 1.1 • 12 Mbps"
            case 2: return "USB 2.0 • 480 Mbps"
            case 3: return "USB 3.0 • 5 Gbps"
            case 4: return "USB 3.2 • 10 Gbps"
            case 5: return "USB 3.2 • 20 Gbps"
            default: return "USB4 • 40 Gbps"
            }
        }

        if bcdUSB >= 0x0400 { return "USB4 • 40 Gbps" }
        if bcdUSB >= 0x0320 { return "USB 3.2 • 10 Gbps" }
        if bcdUSB >= 0x0300 { return "USB 3.0 • 5 Gbps" }
        if bcdUSB >= 0x0200 { return "USB 2.0 • 480 Mbps" }
        return "USB 1.1 • 12 Mbps"
    }

    private static func resolvePowerText(props: [String: Any]) -> String? {
        var currentMA = 0
        if let sink = props["UsbPowerSinkAllocation"] as? Int, sink > 0 {
            currentMA = sink
        } else if let maxP = props["kUSBMaxPower"] as? Int, maxP > 0 {
            currentMA = maxP
        } else if let req = props["Requested Power"] as? Int, req > 0 {
            currentMA = req
        } else if let portAlloc = props["PortCurrentAllocation"] as? Int, portAlloc > 0 {
            currentMA = portAlloc >= 10_000 ? (portAlloc / 1000) : portAlloc
        } else if let bMax = props["bMaxPower"] as? Int, bMax > 0 {
            let speed = (props["Device Speed"] as? Int) ?? 2
            currentMA = bMax * (speed >= 3 ? 8 : 2)
        }

        guard currentMA > 0 else { return nil }
        if currentMA >= 900 {
            let watts = Double(currentMA) * 5.0 / 1000.0
            let formatted = String(format: "%.1f W", watts).replacingOccurrences(of: ".0 W", with: " W")
            return formatted
        }
        return "\(currentMA) mA"
    }
}

// MARK: - Event-Driven Hardware Monitor (IOKit + DiskArbitration, 0% Idle CPU)

final class HardwareMonitor {
    var onChange: (() -> Void)?

    private var notifyPort: IONotificationPortRef?
    private var addedIter: io_iterator_t = 0
    private var removedIter: io_iterator_t = 0
    private var daSession: DASession?
    private var coalescePending = false

    func start() {
        let selfPtr = Unmanaged.passUnretained(self).toOpaque()

        if let port = IONotificationPortCreate(kIOMainPortDefault) {
            notifyPort = port
            if let source = IONotificationPortGetRunLoopSource(port)?.takeUnretainedValue() {
                CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
            }

            IOServiceAddMatchingNotification(
                port,
                kIOFirstMatchNotification,
                IOServiceMatching("IOUSBHostDevice"),
                { refcon, iterator in
                    HardwareMonitor.drain(iterator)
                    guard let refcon else { return }
                    Unmanaged<HardwareMonitor>.fromOpaque(refcon).takeUnretainedValue().scheduleChange()
                },
                selfPtr,
                &addedIter
            )
            HardwareMonitor.drain(addedIter)

            IOServiceAddMatchingNotification(
                port,
                kIOTerminatedNotification,
                IOServiceMatching("IOUSBHostDevice"),
                { refcon, iterator in
                    HardwareMonitor.drain(iterator)
                    guard let refcon else { return }
                    Unmanaged<HardwareMonitor>.fromOpaque(refcon).takeUnretainedValue().scheduleChange()
                },
                selfPtr,
                &removedIter
            )
            HardwareMonitor.drain(removedIter)
        }

        if let session = DASessionCreate(kCFAllocatorDefault) {
            daSession = session
            DASessionScheduleWithRunLoop(session, CFRunLoopGetMain(), CFRunLoopMode.commonModes.rawValue)

            DARegisterDiskAppearedCallback(session, nil, { _, context in
                guard let context else { return }
                Unmanaged<HardwareMonitor>.fromOpaque(context).takeUnretainedValue().scheduleChange()
            }, selfPtr)

            DARegisterDiskDisappearedCallback(session, nil, { _, context in
                guard let context else { return }
                Unmanaged<HardwareMonitor>.fromOpaque(context).takeUnretainedValue().scheduleChange()
            }, selfPtr)

            DARegisterDiskDescriptionChangedCallback(session, nil, nil, { _, _, context in
                guard let context else { return }
                Unmanaged<HardwareMonitor>.fromOpaque(context).takeUnretainedValue().scheduleChange()
            }, selfPtr)
        }
    }

    deinit {
        if addedIter != 0 { IOObjectRelease(addedIter) }
        if removedIter != 0 { IOObjectRelease(removedIter) }
        if let port = notifyPort { IONotificationPortDestroy(port) }
        if let session = daSession {
            DASessionUnscheduleFromRunLoop(session, CFRunLoopGetMain(), CFRunLoopMode.commonModes.rawValue)
        }
    }

    fileprivate static func drain(_ iterator: io_iterator_t) {
        guard iterator != 0 else { return }
        while case let obj = IOIteratorNext(iterator), obj != 0 {
            IOObjectRelease(obj)
        }
    }

    fileprivate func scheduleChange() {
        if !Thread.isMainThread {
            DispatchQueue.main.async { [weak self] in self?.scheduleChange() }
            return
        }
        guard !coalescePending else { return }
        coalescePending = true
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.coalescePending = false
            self.onChange?()
        }
    }
}

// MARK: - UI Helpers

final class GraphiteRootView: NSView {
    override var wantsUpdateLayer: Bool { true }
    override func updateLayer() {
        layer?.backgroundColor = Theme.bgGraphite.cgColor
    }
}

class CardView: NSView {
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.cornerRadius = 8
        layer?.borderWidth = 1
        layer?.backgroundColor = Theme.cardBg.cgColor
        layer?.borderColor = Theme.cardBorder.cgColor
    }
    required init?(coder: NSCoder) { fatalError() }
}

final class DiskCardView: CardView {
    var volumeURL: URL?
    var excludedView: NSView?
    var onOpenVolume: ((URL) -> Void)?
    private var trackingArea: NSTrackingArea?
    private var isHovered = false {
        didSet {
            guard oldValue != isHovered else { return }
            layer?.backgroundColor = (isHovered ? Theme.cardHoverBg : Theme.cardBg).cgColor
        }
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let ta = trackingArea { removeTrackingArea(ta) }
        let ta = NSTrackingArea(
            rect: bounds,
            options: [.mouseEnteredAndExited, .mouseMoved, .activeAlways, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(ta)
        trackingArea = ta
    }

    private func isPointOverExcluded(_ windowPoint: NSPoint) -> Bool {
        guard let excluded = excludedView else { return false }
        let pt = excluded.convert(windowPoint, from: nil)
        return excluded.bounds.insetBy(dx: -2, dy: -2).contains(pt)
    }

    override func mouseEntered(with event: NSEvent) {
        isHovered = !isPointOverExcluded(event.locationInWindow)
    }

    override func mouseMoved(with event: NSEvent) {
        isHovered = !isPointOverExcluded(event.locationInWindow)
    }

    override func mouseExited(with event: NSEvent) {
        isHovered = false
    }

    override func resetCursorRects() {
        super.resetCursorRects()
        addCursorRect(bounds, cursor: .pointingHand)
    }

    override func mouseUp(with event: NSEvent) {
        guard event.clickCount >= 1 else { return }
        let local = convert(event.locationInWindow, from: nil)
        guard bounds.contains(local), !isPointOverExcluded(event.locationInWindow) else {
            super.mouseUp(with: event)
            return
        }
        if let url = volumeURL {
            onOpenVolume?(url)
        }
    }
}

final class UsageProgressBar: NSView {
    private let fillLayer = CALayer()
    private let ratio: CGFloat
    private let fillColor: NSColor

    init(ratio: Double) {
        let clamped = min(1.0, max(0.0, ratio))
        self.ratio = CGFloat(clamped)
        self.fillColor = clamped > 0.85 ? Theme.warnFill : Theme.iceBlue
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = 1.75
        layer?.masksToBounds = true
        layer?.backgroundColor = Theme.trackBg.cgColor

        fillLayer.cornerRadius = 1.75
        fillLayer.backgroundColor = fillColor.cgColor
        layer?.addSublayer(fillLayer)
        translatesAutoresizingMaskIntoConstraints = false
        heightAnchor.constraint(equalToConstant: 3.5).isActive = true
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        let w = bounds.width * ratio
        fillLayer.frame = CGRect(x: 0, y: 0, width: ratio > 0 ? max(3.5, w) : 0, height: bounds.height)
        CATransaction.commit()
    }
}

final class ActionButton: NSButton {
    var payloadURL: URL?

    init(title: String, target: AnyObject?, action: Selector) {
        super.init(frame: .zero)
        self.title = title
        self.target = target
        self.action = action
        isBordered = false
        wantsLayer = true
        layer?.cornerRadius = 6
        layer?.backgroundColor = Theme.iceBlueFill.cgColor
        layer?.borderWidth = 1
        layer?.borderColor = Theme.iceBlueBorder.cgColor
        contentTintColor = Theme.iceBlue
        font = .systemFont(ofSize: 11, weight: .semibold)
        translatesAutoresizingMaskIntoConstraints = false

        let attr = NSAttributedString(string: title, attributes: [
            .font: NSFont.systemFont(ofSize: 11, weight: .semibold),
            .foregroundColor: Theme.iceBlue
        ])
        attributedTitle = attr
    }

    required init?(coder: NSCoder) { fatalError() }

    override var intrinsicContentSize: NSSize {
        let base = super.intrinsicContentSize
        return NSSize(width: base.width + 16, height: 22)
    }
}

private func makeBadge(text: String, fg: NSColor, bg: NSColor, border: NSColor? = nil) -> NSView {
    let box = NSView()
    box.wantsLayer = true
    box.layer?.cornerRadius = 5
    box.layer?.backgroundColor = bg.cgColor
    if let border {
        box.layer?.borderWidth = 1
        box.layer?.borderColor = border.cgColor
    }
    box.translatesAutoresizingMaskIntoConstraints = false

    let label = NSTextField(labelWithString: text)
    label.font = .monospacedDigitSystemFont(ofSize: 10.5, weight: .medium)
    label.textColor = fg
    label.translatesAutoresizingMaskIntoConstraints = false
    box.addSubview(label)

    NSLayoutConstraint.activate([
        label.leadingAnchor.constraint(equalTo: box.leadingAnchor, constant: 6),
        label.trailingAnchor.constraint(equalTo: box.trailingAnchor, constant: -6),
        label.topAnchor.constraint(equalTo: box.topAnchor, constant: 2),
        label.bottomAnchor.constraint(equalTo: box.bottomAnchor, constant: -2)
    ])
    return box
}

// MARK: - Popover View Controller

final class PopoverViewController: NSViewController {
    var onRefreshRequested: (() -> Void)?
    var onEjectDisk: ((URL) -> Void)?
    var onEjectAllDisks: (() -> Void)?
    var onOpenDisk: ((URL) -> Void)?
    var onShowMenuRequested: ((NSView) -> Void)?

    private let contentStack = NSStackView()
    private let countBadgeLabel = NSTextField(labelWithString: "0")
    private var scrollConstraint: NSLayoutConstraint?

    override func loadView() {
        let root = GraphiteRootView(frame: NSRect(x: 0, y: 0, width: 332, height: 200))
        root.wantsLayer = true
        root.appearance = NSAppearance(named: .darkAqua)
        self.view = root

        // Top Bar
        let headerRow = NSStackView()
        headerRow.orientation = .horizontal
        headerRow.alignment = .centerY
        headerRow.spacing = 8
        headerRow.translatesAutoresizingMaskIntoConstraints = false

        let iconView = NSImageView()
        if let img = NSImage(systemSymbolName: "cable.connector", accessibilityDescription: "Portgeç") {
            iconView.image = img.withSymbolConfiguration(.init(pointSize: 13, weight: .semibold))
        }
        iconView.contentTintColor = Theme.iceBlue

        let titleLabel = NSTextField(labelWithString: "Portgeç")
        titleLabel.font = .systemFont(ofSize: 13.5, weight: .bold)
        titleLabel.textColor = Theme.textPrimary

        let countWrap = NSView()
        countWrap.wantsLayer = true
        countWrap.layer?.cornerRadius = 7
        countWrap.layer?.backgroundColor = Theme.iceBlueFill.cgColor
        countWrap.translatesAutoresizingMaskIntoConstraints = false
        countBadgeLabel.font = .monospacedDigitSystemFont(ofSize: 10.5, weight: .semibold)
        countBadgeLabel.textColor = Theme.iceBlue
        countBadgeLabel.translatesAutoresizingMaskIntoConstraints = false
        countWrap.addSubview(countBadgeLabel)
        NSLayoutConstraint.activate([
            countBadgeLabel.leadingAnchor.constraint(equalTo: countWrap.leadingAnchor, constant: 6),
            countBadgeLabel.trailingAnchor.constraint(equalTo: countWrap.trailingAnchor, constant: -6),
            countBadgeLabel.topAnchor.constraint(equalTo: countWrap.topAnchor, constant: 1.5),
            countBadgeLabel.bottomAnchor.constraint(equalTo: countWrap.bottomAnchor, constant: -1.5)
        ])

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let refreshBtn = makeIconButton(symbol: "arrow.clockwise", tooltip: "Yenile", action: #selector(tapRefresh))
        let gearBtn = makeIconButton(symbol: "gearshape", tooltip: "Ayarlar", action: #selector(tapSettings(_:)))

        headerRow.addArrangedSubview(iconView)
        headerRow.addArrangedSubview(titleLabel)
        headerRow.addArrangedSubview(countWrap)
        headerRow.addArrangedSubview(spacer)
        headerRow.addArrangedSubview(refreshBtn)
        headerRow.addArrangedSubview(gearBtn)

        let sep = NSView()
        sep.wantsLayer = true
        sep.layer?.backgroundColor = Theme.divider.cgColor
        sep.translatesAutoresizingMaskIntoConstraints = false

        // Scrollable Stack
        let scrollView = NSScrollView()
        scrollView.drawsBackground = false
        scrollView.hasVerticalScroller = true
        scrollView.autohidesScrollers = true
        scrollView.borderType = .noBorder
        scrollView.translatesAutoresizingMaskIntoConstraints = false

        contentStack.orientation = .vertical
        contentStack.alignment = .leading
        contentStack.spacing = 8
        contentStack.edgeInsets = NSEdgeInsets(top: 10, left: 12, bottom: 12, right: 12)
        contentStack.translatesAutoresizingMaskIntoConstraints = false

        let flippedDoc = FlippedView()
        flippedDoc.translatesAutoresizingMaskIntoConstraints = false
        flippedDoc.addSubview(contentStack)
        scrollView.documentView = flippedDoc

        root.addSubview(headerRow)
        root.addSubview(sep)
        root.addSubview(scrollView)

        let heightConstraint = scrollView.heightAnchor.constraint(equalToConstant: 120)
        scrollConstraint = heightConstraint

        NSLayoutConstraint.activate([
            root.widthAnchor.constraint(equalToConstant: 332),

            headerRow.topAnchor.constraint(equalTo: root.topAnchor, constant: 10),
            headerRow.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 12),
            headerRow.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -12),

            sep.topAnchor.constraint(equalTo: headerRow.bottomAnchor, constant: 9),
            sep.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            sep.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            sep.heightAnchor.constraint(equalToConstant: 1),

            scrollView.topAnchor.constraint(equalTo: sep.bottomAnchor),
            scrollView.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            heightConstraint,

            flippedDoc.topAnchor.constraint(equalTo: scrollView.contentView.topAnchor),
            flippedDoc.leadingAnchor.constraint(equalTo: scrollView.contentView.leadingAnchor),
            flippedDoc.trailingAnchor.constraint(equalTo: scrollView.contentView.trailingAnchor),

            contentStack.topAnchor.constraint(equalTo: flippedDoc.topAnchor),
            contentStack.leadingAnchor.constraint(equalTo: flippedDoc.leadingAnchor),
            contentStack.trailingAnchor.constraint(equalTo: flippedDoc.trailingAnchor),
            contentStack.bottomAnchor.constraint(equalTo: flippedDoc.bottomAnchor)
        ])
    }

    private func addFullWidthView(_ child: NSView) {
        child.translatesAutoresizingMaskIntoConstraints = false
        contentStack.addArrangedSubview(child)
        NSLayoutConstraint.activate([
            child.leadingAnchor.constraint(equalTo: contentStack.leadingAnchor, constant: 12),
            child.trailingAnchor.constraint(equalTo: contentStack.trailingAnchor, constant: -12)
        ])
    }

    func render(disks: [ExternalDisk], devices: [USBDeviceInfo]) {
        guard isViewLoaded else { return }

        let uniqueCount = disks.count + devices.count
        countBadgeLabel.stringValue = "\(uniqueCount)"
        contentStack.arrangedSubviews.forEach {
            contentStack.removeArrangedSubview($0)
            $0.removeFromSuperview()
        }

        if disks.isEmpty && devices.isEmpty {
            addFullWidthView(buildEmptyView())
        } else {
            if !disks.isEmpty {
                let header = buildSectionHeader(
                    title: "BAĞLI HARİCİ DİSKLER",
                    showEjectAll: disks.count >= 2
                )
                addFullWidthView(header)
                for disk in disks {
                    addFullWidthView(buildDiskCard(disk))
                }
            }

            if !devices.isEmpty {
                if !disks.isEmpty {
                    let gap = NSView()
                    gap.translatesAutoresizingMaskIntoConstraints = false
                    gap.heightAnchor.constraint(equalToConstant: 4).isActive = true
                    addFullWidthView(gap)
                }
                addFullWidthView(buildSectionHeader(title: "USB / THUNDERBOLT CİHAZLARI", showEjectAll: false))
                for dev in devices {
                    addFullWidthView(buildDeviceCard(dev))
                }
            }
        }

        contentStack.layoutSubtreeIfNeeded()
        let fittingHeight = contentStack.fittingSize.height
        let clamped = min(max(fittingHeight, 108), 420)
        scrollConstraint?.constant = clamped
        preferredContentSize = NSSize(width: 332, height: clamped + 44)
    }

    private func buildSectionHeader(title: String, showEjectAll: Bool) -> NSView {
        let row = NSStackView()
        row.orientation = .horizontal
        row.alignment = .centerY
        row.translatesAutoresizingMaskIntoConstraints = false

        let lbl = NSTextField(labelWithString: title)
        lbl.font = .systemFont(ofSize: 10, weight: .bold)
        lbl.textColor = Theme.textSecondary

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        row.addArrangedSubview(lbl)
        row.addArrangedSubview(spacer)

        if showEjectAll {
            let btn = ActionButton(title: "Tümünü Çıkar", target: self, action: #selector(tapEjectAll))
            row.addArrangedSubview(btn)
        }
        return row
    }

    private func buildDiskCard(_ disk: ExternalDisk) -> NSView {
        let card = DiskCardView()
        card.volumeURL = disk.url
        card.onOpenVolume = { [weak self] url in
            self?.onOpenDisk?(url)
        }
        card.translatesAutoresizingMaskIntoConstraints = false

        let icon = NSImageView()
        if let img = NSImage(systemSymbolName: "externaldrive.fill", accessibilityDescription: nil) {
            icon.image = img.withSymbolConfiguration(.init(pointSize: 15, weight: .medium))
        }
        icon.contentTintColor = Theme.iceBlue
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)

        let nameLabel = NSTextField(labelWithString: disk.name)
        nameLabel.font = .systemFont(ofSize: 12.5, weight: .semibold)
        nameLabel.textColor = Theme.textPrimary
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let titleRow = NSStackView(views: [nameLabel])
        titleRow.orientation = .horizontal
        titleRow.alignment = .centerY
        titleRow.spacing = 6
        titleRow.translatesAutoresizingMaskIntoConstraints = false

        if let fs = disk.fsType {
            let fsPill = makeBadge(text: fs, fg: Theme.textSecondary, bg: Theme.fsFill)
            fsPill.setContentHuggingPriority(.required, for: .horizontal)
            fsPill.setContentCompressionResistancePriority(.required, for: .horizontal)
            titleRow.addArrangedSubview(fsPill)
        }

        let ejectBtn = ActionButton(title: "⏏ Çıkar", target: self, action: #selector(tapEjectSingle(_:)))
        ejectBtn.payloadURL = disk.url
        ejectBtn.setContentHuggingPriority(.required, for: .horizontal)
        ejectBtn.setContentCompressionResistancePriority(.required, for: .horizontal)
        card.excludedView = ejectBtn

        let capLabel = NSTextField(labelWithString: disk.capacityText)
        capLabel.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        capLabel.textColor = Theme.textSecondary

        let bodyStack = NSStackView(views: [titleRow, capLabel])
        bodyStack.orientation = .vertical
        bodyStack.alignment = .leading
        bodyStack.spacing = 4
        bodyStack.translatesAutoresizingMaskIntoConstraints = false

        var progressBar: UsageProgressBar?
        if let ratio = disk.usedRatio {
            let bar = UsageProgressBar(ratio: ratio)
            bodyStack.addArrangedSubview(bar)
            progressBar = bar
        }

        if disk.speedBadge != nil || disk.powerText != nil {
            let badgeRow = NSStackView()
            badgeRow.orientation = .horizontal
            badgeRow.alignment = .centerY
            badgeRow.spacing = 6
            badgeRow.translatesAutoresizingMaskIntoConstraints = false

            if let speed = disk.speedBadge {
                badgeRow.addArrangedSubview(makeBadge(
                    text: speed,
                    fg: Theme.iceBlue,
                    bg: Theme.iceBlueFill,
                    border: Theme.iceBlueBorder
                ))
            }
            if let power = disk.powerText {
                badgeRow.addArrangedSubview(makeBadge(
                    text: "⚡ \(power)",
                    fg: Theme.textSecondary,
                    bg: Theme.powerFill
                ))
            }
            bodyStack.addArrangedSubview(badgeRow)
        }

        card.addSubview(icon)
        card.addSubview(bodyStack)
        card.addSubview(ejectBtn)

        var constraints: [NSLayoutConstraint] = [
            icon.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 10),
            icon.topAnchor.constraint(equalTo: card.topAnchor, constant: 11),
            icon.widthAnchor.constraint(equalToConstant: 20),

            ejectBtn.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -10),
            ejectBtn.topAnchor.constraint(equalTo: card.topAnchor, constant: 8),

            bodyStack.leadingAnchor.constraint(equalTo: icon.trailingAnchor, constant: 8),
            bodyStack.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -10),
            bodyStack.topAnchor.constraint(equalTo: card.topAnchor, constant: 8),
            bodyStack.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -9),

            titleRow.trailingAnchor.constraint(lessThanOrEqualTo: ejectBtn.leadingAnchor, constant: -8),
            capLabel.trailingAnchor.constraint(lessThanOrEqualTo: ejectBtn.leadingAnchor, constant: -8)
        ]
        if let bar = progressBar {
            constraints.append(bar.widthAnchor.constraint(equalTo: bodyStack.widthAnchor))
        }
        NSLayoutConstraint.activate(constraints)
        return card
    }

    private func buildDeviceCard(_ dev: USBDeviceInfo) -> NSView {
        let card = CardView()
        card.translatesAutoresizingMaskIntoConstraints = false

        let icon = NSImageView()
        if let img = NSImage(systemSymbolName: "cable.connector.horizontal", accessibilityDescription: nil) {
            icon.image = img.withSymbolConfiguration(.init(pointSize: 14, weight: .medium))
        }
        icon.contentTintColor = Theme.iceBlue
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)

        let titleText = if let vendor = dev.vendor { "\(dev.name) · \(vendor)" } else { dev.name }
        let nameLabel = NSTextField(labelWithString: titleText)
        nameLabel.font = .systemFont(ofSize: 12.5, weight: .medium)
        nameLabel.textColor = Theme.textPrimary
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let badgeRow = NSStackView()
        badgeRow.orientation = .horizontal
        badgeRow.alignment = .centerY
        badgeRow.spacing = 6
        badgeRow.translatesAutoresizingMaskIntoConstraints = false

        let speedPill = makeBadge(
            text: dev.speedBadge,
            fg: Theme.iceBlue,
            bg: Theme.iceBlueFill,
            border: Theme.iceBlueBorder
        )
        badgeRow.addArrangedSubview(speedPill)

        if let power = dev.powerText {
            let powerPill = makeBadge(
                text: "⚡ \(power)",
                fg: Theme.textSecondary,
                bg: Theme.powerFill
            )
            badgeRow.addArrangedSubview(powerPill)
        }

        let vStack = NSStackView(views: [nameLabel, badgeRow])
        vStack.orientation = .vertical
        vStack.alignment = .leading
        vStack.spacing = 5
        vStack.translatesAutoresizingMaskIntoConstraints = false

        card.addSubview(icon)
        card.addSubview(vStack)

        NSLayoutConstraint.activate([
            icon.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 10),
            icon.centerYAnchor.constraint(equalTo: card.centerYAnchor),
            icon.widthAnchor.constraint(equalToConstant: 20),

            vStack.leadingAnchor.constraint(equalTo: icon.trailingAnchor, constant: 8),
            vStack.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -10),
            vStack.topAnchor.constraint(equalTo: card.topAnchor, constant: 8),
            vStack.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -8)
        ])
        return card
    }

    private func buildEmptyView() -> NSView {
        let wrap = NSView()
        wrap.translatesAutoresizingMaskIntoConstraints = false

        let icon = NSImageView()
        if let img = NSImage(systemSymbolName: "cable.connector", accessibilityDescription: nil) {
            icon.image = img.withSymbolConfiguration(.init(pointSize: 22, weight: .regular))
        }
        icon.contentTintColor = Theme.textSecondary
        icon.translatesAutoresizingMaskIntoConstraints = false

        let label = NSTextField(labelWithString: "Bağlı harici cihaz yok")
        label.font = .systemFont(ofSize: 12.5, weight: .medium)
        label.textColor = Theme.textSecondary
        label.translatesAutoresizingMaskIntoConstraints = false

        wrap.addSubview(icon)
        wrap.addSubview(label)

        NSLayoutConstraint.activate([
            wrap.heightAnchor.constraint(equalToConstant: 88),
            icon.centerXAnchor.constraint(equalTo: wrap.centerXAnchor),
            icon.topAnchor.constraint(equalTo: wrap.topAnchor, constant: 16),
            label.centerXAnchor.constraint(equalTo: wrap.centerXAnchor),
            label.topAnchor.constraint(equalTo: icon.bottomAnchor, constant: 8)
        ])
        return wrap
    }

    private func makeIconButton(symbol: String, tooltip: String, action: Selector) -> NSButton {
        let btn = NSButton()
        btn.isBordered = false
        btn.bezelStyle = .inline
        btn.toolTip = tooltip
        btn.target = self
        btn.action = action
        if let img = NSImage(systemSymbolName: symbol, accessibilityDescription: tooltip) {
            btn.image = img.withSymbolConfiguration(.init(pointSize: 12, weight: .medium))
        }
        btn.contentTintColor = Theme.textSecondary
        btn.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            btn.widthAnchor.constraint(equalToConstant: 22),
            btn.heightAnchor.constraint(equalToConstant: 22)
        ])
        return btn
    }

    @objc private func tapRefresh() {
        onRefreshRequested?()
    }

    @objc private func tapSettings(_ sender: NSButton) {
        onShowMenuRequested?(sender)
    }

    @objc private func tapEjectSingle(_ sender: ActionButton) {
        guard let url = sender.payloadURL else { return }
        onEjectDisk?(url)
    }

    @objc private func tapEjectAll() {
        onEjectAllDisks?()
    }
}

final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}

// MARK: - AppDelegate

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let hideWhenEmptyKey = "hideIconWhenEmpty"

    private var statusItem: NSStatusItem!
    private let popover = NSPopover()
    private let popoverVC = PopoverViewController()
    private let monitor = HardwareMonitor()

    private var disks: [ExternalDisk] = []
    private var devices: [USBDeviceInfo] = []

    private var hideIconWhenEmpty: Bool {
        get { UserDefaults.standard.bool(forKey: hideWhenEmptyKey) }
        set { UserDefaults.standard.set(newValue, forKey: hideWhenEmptyKey) }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupStatusItem()
        setupPopover()

        monitor.onChange = { [weak self] in
            self?.refreshHardware()
        }
        monitor.start()
        refreshHardware()
    }

    private func setupStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.autosaveName = "com.skyeso.portgec.statusItem"
        if let button = statusItem.button {
            if let img = NSImage(systemSymbolName: "cable.connector", accessibilityDescription: "Portgeç") {
                img.isTemplate = true
                button.image = img
            } else {
                button.title = "Portgeç"
            }
            button.target = self
            button.action = #selector(handleStatusBarClick(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }
    }

    private func setupPopover() {
        popover.contentViewController = popoverVC
        popover.behavior = .transient
        popover.animates = true
        popover.appearance = NSAppearance(named: .darkAqua)

        popoverVC.onRefreshRequested = { [weak self] in
            self?.refreshHardware()
        }
        popoverVC.onEjectDisk = { [weak self] url in
            self?.ejectDisk(at: url)
        }
        popoverVC.onEjectAllDisks = { [weak self] in
            self?.ejectAllDisks()
        }
        popoverVC.onOpenDisk = { [weak self] url in
            NSWorkspace.shared.open(url)
            self?.popover.performClose(nil)
        }
        popoverVC.onShowMenuRequested = { [weak self] anchor in
            guard let self else { return }
            let menu = self.buildContextMenu()
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: anchor.bounds.height + 4), in: anchor)
        }
    }

    func refreshHardware() {
        let snapshot = HardwareScanner.fetchHardwareSnapshot()
        disks = snapshot.disks
        devices = snapshot.nonDiskUSBDevices

        if hideIconWhenEmpty {
            let shouldBeVisible = !(disks.isEmpty && devices.isEmpty)
            if statusItem.isVisible != shouldBeVisible {
                if !shouldBeVisible && popover.isShown {
                    popover.performClose(nil)
                }
                statusItem.isVisible = shouldBeVisible
            }
        }

        if popover.isShown || popoverVC.isViewLoaded {
            popoverVC.render(disks: disks, devices: devices)
        }
    }

    @objc private func handleStatusBarClick(_ sender: NSStatusBarButton) {
        guard let event = NSApp.currentEvent else {
            togglePopover(sender)
            return
        }

        let isRightClick = (event.type == .rightMouseUp) || event.modifierFlags.contains(.control)
        if isRightClick {
            if popover.isShown { popover.performClose(nil) }
            let menu = buildContextMenu()
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
        } else {
            togglePopover(sender)
        }
    }

    private func togglePopover(_ button: NSStatusBarButton) {
        if popover.isShown {
            popover.performClose(nil)
        } else {
            _ = popoverVC.view
            refreshHardware()
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    private func buildContextMenu() -> NSMenu {
        let menu = NSMenu()

        let refreshItem = NSMenuItem(title: "Yenile", action: #selector(menuRefresh), keyEquivalent: "r")
        refreshItem.target = self
        menu.addItem(refreshItem)

        let hideEmptyItem = NSMenuItem(title: "Boşken İkonu Gizle", action: #selector(menuToggleHideEmpty), keyEquivalent: "")
        hideEmptyItem.target = self
        hideEmptyItem.state = hideIconWhenEmpty ? .on : .off
        menu.addItem(hideEmptyItem)

        let loginItem = NSMenuItem(title: "Oturum Açıldığında Başlat", action: #selector(menuToggleLoginItem), keyEquivalent: "")
        loginItem.target = self
        loginItem.state = (SMAppService.mainApp.status == .enabled) ? .on : .off
        menu.addItem(loginItem)

        menu.addItem(.separator())

        let quitItem = NSMenuItem(title: "Çıkış", action: #selector(menuQuit), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        return menu
    }

    @objc private func menuRefresh() {
        refreshHardware()
    }

    @objc private func menuToggleHideEmpty() {
        hideIconWhenEmpty.toggle()
        if !hideIconWhenEmpty, !statusItem.isVisible {
            statusItem.isVisible = true
        }
        refreshHardware()
    }

    @objc private func menuToggleLoginItem() {
        let service = SMAppService.mainApp
        do {
            if service.status == .enabled {
                try service.unregister()
            } else {
                try service.register()
            }
        } catch {
            let alert = NSAlert()
            alert.messageText = "Oturum Açılış Ayarı Güncellenemedi"
            alert.informativeText = error.localizedDescription
            alert.alertStyle = .warning
            alert.runModal()
        }
    }

    @objc private func menuQuit() {
        NSApp.terminate(nil)
    }

    private func ejectDisk(at url: URL) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                try NSWorkspace.shared.unmountAndEjectDevice(at: url)
                DispatchQueue.main.async { self?.refreshHardware() }
            } catch {
                DispatchQueue.main.async {
                    self?.refreshHardware()
                    let alert = NSAlert()
                    alert.messageText = "Disk Çıkarılamadı"
                    alert.informativeText = "\"\(url.lastPathComponent)\" şu anda kullanımda olabilir.\n\(error.localizedDescription)"
                    alert.alertStyle = .warning
                    alert.runModal()
                }
            }
        }
    }

    private func ejectAllDisks() {
        let targets = disks.map(\.url)
        guard !targets.isEmpty else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var failed: [String] = []
            for url in targets {
                do {
                    try NSWorkspace.shared.unmountAndEjectDevice(at: url)
                } catch {
                    failed.append(url.lastPathComponent)
                }
            }
            DispatchQueue.main.async {
                self?.refreshHardware()
                if !failed.isEmpty {
                    let alert = NSAlert()
                    alert.messageText = "Bazı Diskler Çıkarılamadı"
                    alert.informativeText = "Kullanımda olan birimler: \(failed.joined(separator: ", "))"
                    alert.alertStyle = .warning
                    alert.runModal()
                }
            }
        }
    }
}

// MARK: - Entry Point

ensureSingleInstance()
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
