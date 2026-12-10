import AppKit
import Darwin

@_silgen_name("proc_pidpath")
private func c_proc_pidpath(_ pid: Int32, _ buffer: UnsafeMutableRawPointer, _ buffersize: UInt32) -> Int32

enum ScanTab: Int {
    case listening = 0
    case established = 1
}

struct PortEntry {
    let key: String
    let port: Int
    let remoteEndpoint: String // Empty for listening, "IP:Port" for established
    let command: String
    let pid: pid_t
    var proto: String
    var isPublic: Bool
    var addresses: Set<String>
    let execPath: String
    let explanation: String
    let isAppleSystem: Bool
}

// MARK: - Process Metadata & Dictionary Resolver

enum ProcessInspector {
    private static let procPathMaxSize: UInt32 = 4096

    private static let airDropDaemons: Set<String> = [
        "rapportd", "sharingd", "replicatord"
    ]

    private static let devServers: Set<String> = [
        "python", "python3", "node", "ruby", "php", "go", "java",
        "vite", "next-server", "bun", "deno", "cargo", "uvicorn", "gunicorn"
    ]

    private static let knownAppleProcesses: Set<String> = [
        "controlcenter", "rapportd", "sharingd", "replicatord",
        "mdnsresponder", "mdnsresponderhelper", "weatherwidget",
        "wifiagent", "identityservicesd", "apsd", "airplayxpchelper",
        "systemuiserver", "finder", "dock", "windowserver", "loginwindow",
        "launchd", "configd", "netbiosd", "kdc", "cupsd", "bluetoothd",
        "airportd", "symptomsd", "nsurlsessiond", "cloudd", "trustd",
        "remoted", "usbmuxd", "avconferenced", "homed", "familycircled"
    ]

    private static let fallbackApplePaths: [String: String] = [
        "controlcenter": "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter",
        "mdnsresponder": "/usr/sbin/mDNSResponder",
        "rapportd": "/usr/libexec/rapportd",
        "sharingd": "/usr/libexec/sharingd",
        "replicatord": "/System/Library/PrivateFrameworks/ReplicatorCore.framework/Support/replicatord",
        "apsd": "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd",
        "configd": "/usr/libexec/configd",
        "netbiosd": "/usr/sbin/netbiosd",
        "cupsd": "/usr/sbin/cupsd",
        "launchd": "/sbin/launchd"
    ]

    static func collectPsPaths() -> [pid_t: String] {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/ps")
        proc.arguments = ["-axo", "pid=,comm="]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            let output = String(decoding: data, as: UTF8.self)
            var result: [pid_t: String] = [:]
            for line in output.split(separator: "\n") {
                let trimmed = line.drop(while: { $0 == " " || $0 == "\t" })
                guard let spaceIdx = trimmed.firstIndex(where: { $0 == " " || $0 == "\t" }) else { continue }
                guard let pid = pid_t(trimmed[..<spaceIdx]) else { continue }
                let comm = String(trimmed[spaceIdx...].drop(while: { $0 == " " || $0 == "\t" }))
                if comm.hasPrefix("/") {
                    result[pid] = comm
                }
            }
            return result
        } catch {
            return [:]
        }
    }

    static func resolveExecPath(pid: pid_t, command: String, psMap: [pid_t: String]) -> String {
        var buf = [UInt8](repeating: 0, count: Int(procPathMaxSize))
        let ret = buf.withUnsafeMutableBytes { ptr -> Int32 in
            guard let base = ptr.baseAddress else { return 0 }
            return c_proc_pidpath(pid, base, procPathMaxSize)
        }
        if ret > 0 {
            if let nul = buf.firstIndex(of: 0) {
                return String(decoding: buf[..<nul], as: UTF8.self)
            }
            return String(decoding: buf, as: UTF8.self)
        }
        if let psPath = psMap[pid], !psPath.isEmpty {
            return psPath
        }
        if let fallback = fallbackApplePaths[command.lowercased()] {
            return fallback
        }
        return ""
    }

    static func classify(command: String, port: Int, execPath: String) -> (explanation: String, isAppleSystem: Bool) {
        let lowerCmd = command.lowercased()
        let baseName = (execPath as NSString).lastPathComponent.lowercased()

        let isDevTool = devServers.contains(lowerCmd) || devServers.contains(baseName)
            || lowerCmd.hasPrefix("python3.") || baseName.hasPrefix("python3.")

        let pathIsSystem = !isDevTool && (
            execPath.hasPrefix("/System/") ||
            execPath.hasPrefix("/usr/") ||
            execPath.hasPrefix("/sbin/") ||
            execPath.hasPrefix("/libexec/")
        )
        let isApple = !isDevTool && (pathIsSystem || knownAppleProcesses.contains(lowerCmd))

        if lowerCmd == "controlcenter" && (port == 5000 || port == 7000 || port > 0) {
            return ("AirPlay Alıcısı (Apple Sistem)", true)
        }
        if airDropDaemons.contains(lowerCmd) {
            return ("AirDrop & Handoff Senkronizasyonu (Apple Sistem)", true)
        }
        if lowerCmd == "mdnsresponder" || port == 5353 {
            return ("Ağ Cihazı Keşfi (TV / Yazıcı / Chromecast)", lowerCmd == "mdnsresponder" ? true : isApple)
        }
        if lowerCmd == "weatherwidget" || lowerCmd.contains("weatherwidget") {
            return ("macOS Hava Durumu Araç Takımı", true)
        }
        if isDevTool {
            return ("Yerel Geliştirme Sunucusu", false)
        }
        if isApple {
            return ("macOS Sistem Servisi", true)
        }
        return ("Kullanıcı Uygulaması", false)
    }

    static func appBundlePath(from execPath: String) -> String? {
        guard !execPath.isEmpty else { return nil }
        if let range = execPath.range(of: ".app/") {
            return String(execPath[..<range.upperBound].dropLast())
        }
        if execPath.hasSuffix(".app") {
            return execPath
        }
        return nil
    }

    static func localWiFiIPv4() -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }

        var candidates: [String: String] = [:]
        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let cur = ptr {
            let flags = Int32(cur.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0 && (flags & IFF_LOOPBACK) == 0
            if isUp, let addr = cur.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: cur.pointee.ifa_name)
                var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var hostBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &sin.sin_addr, &hostBuf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(cString: hostBuf)
                    if !ip.hasPrefix("169.254.") {
                        candidates[name] = ip
                    }
                }
            }
            ptr = cur.pointee.ifa_next
        }

        if let en0 = candidates["en0"] { return en0 }
        if let en1 = candidates["en1"] { return en1 }
        for key in candidates.keys.sorted() where key.hasPrefix("en") {
            return candidates[key]
        }
        return candidates.values.first
    }
}

// MARK: - Custom Table Cell Views

final class AppCellView: NSView {
    let iconView = NSImageView()
    let titleField = NSTextField(labelWithString: "")
    let subtitleField = NSTextField(labelWithString: "")

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        iconView.imageScaling = .scaleProportionallyUpOrDown
        iconView.translatesAutoresizingMaskIntoConstraints = false

        titleField.font = .systemFont(ofSize: 13, weight: .semibold)
        titleField.textColor = .labelColor
        titleField.lineBreakMode = .byTruncatingTail

        subtitleField.font = .systemFont(ofSize: 11, weight: .regular)
        subtitleField.textColor = .secondaryLabelColor
        subtitleField.lineBreakMode = .byTruncatingTail

        let textStack = NSStackView(views: [titleField, subtitleField])
        textStack.orientation = .vertical
        textStack.alignment = .leading
        textStack.spacing = 1
        textStack.translatesAutoresizingMaskIntoConstraints = false

        addSubview(iconView)
        addSubview(textStack)

        NSLayoutConstraint.activate([
            iconView.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 4),
            iconView.centerYAnchor.constraint(equalTo: centerYAnchor),
            iconView.widthAnchor.constraint(equalToConstant: 26),
            iconView.heightAnchor.constraint(equalToConstant: 26),

            textStack.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 8),
            textStack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -4),
            textStack.centerYAnchor.constraint(equalTo: centerYAnchor)
        ])
    }

    required init?(coder: NSCoder) { nil }
}

final class BadgeCellView: NSView {
    let protoField = NSTextField(labelWithString: "")
    let systemBadge = NSTextField(labelWithString: "")
    let scopeBadge = NSTextField(labelWithString: "")

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        Self.stylePill(protoField, font: .monospacedSystemFont(ofSize: 10.5, weight: .semibold))
        Self.stylePill(systemBadge, font: .systemFont(ofSize: 11, weight: .semibold))
        Self.stylePill(scopeBadge, font: .systemFont(ofSize: 11, weight: .semibold))

        let stack = NSStackView(views: [protoField, systemBadge, scopeBadge])
        stack.orientation = .horizontal
        stack.spacing = 5
        stack.alignment = .centerY
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)

        NSLayoutConstraint.activate([
            protoField.widthAnchor.constraint(greaterThanOrEqualToConstant: 34),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -2),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor)
        ])
    }

    private static func stylePill(_ tf: NSTextField, font: NSFont) {
        tf.font = font
        tf.wantsLayer = true
        tf.layer?.cornerRadius = 5
        tf.alignment = .center
        tf.lineBreakMode = .byClipping
    }

    required init?(coder: NSCoder) { nil }
}

final class ActionCellView: NSView {
    let openButton = NSButton(title: "Tarayıcıda Aç", target: nil, action: nil)
    let killButton = NSButton(title: "Kapat", target: nil, action: nil)

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        openButton.bezelStyle = .rounded
        openButton.controlSize = .small
        openButton.font = .systemFont(ofSize: 11, weight: .medium)

        killButton.bezelStyle = .rounded
        killButton.controlSize = .small
        killButton.font = .systemFont(ofSize: 11, weight: .semibold)
        killButton.bezelColor = .systemRed

        let stack = NSStackView(views: [openButton, killButton])
        stack.orientation = .horizontal
        stack.spacing = 6
        stack.alignment = .centerY
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)

        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 4),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor)
        ])
    }

    required init?(coder: NSCoder) { nil }
}

// MARK: - Detail Summary Card

final class DetailCardView: NSView {
    let iconView = NSImageView()
    let titleLabel = NSTextField(labelWithString: "")
    let whatLabel = NSTextField(labelWithString: "")
    let pathLabel = NSTextField(labelWithString: "")
    let riskLabel = NSTextField(labelWithString: "")
    let revealButton = NSButton(title: "Finder'da Göster", target: nil, action: nil)

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.cornerRadius = 8
        layer?.borderWidth = 1

        iconView.imageScaling = .scaleProportionallyUpOrDown
        iconView.translatesAutoresizingMaskIntoConstraints = false

        Self.configureSingleLine(titleLabel, font: .systemFont(ofSize: 13, weight: .bold), color: .labelColor, breakMode: .byTruncatingTail)
        Self.configureSingleLine(whatLabel, font: .systemFont(ofSize: 12, weight: .medium), color: .labelColor, breakMode: .byTruncatingTail)
        Self.configureSingleLine(pathLabel, font: .monospacedSystemFont(ofSize: 11, weight: .regular), color: .secondaryLabelColor, breakMode: .byTruncatingMiddle)
        Self.configureSingleLine(riskLabel, font: .systemFont(ofSize: 12, weight: .medium), color: .labelColor, breakMode: .byTruncatingTail)

        revealButton.bezelStyle = .rounded
        revealButton.controlSize = .regular
        revealButton.font = .systemFont(ofSize: 12, weight: .medium)
        revealButton.translatesAutoresizingMaskIntoConstraints = false
        revealButton.setContentHuggingPriority(.required, for: .horizontal)
        revealButton.setContentCompressionResistancePriority(.required, for: .horizontal)

        let infoStack = NSStackView(views: [titleLabel, whatLabel, pathLabel, riskLabel])
        infoStack.orientation = .vertical
        infoStack.alignment = .leading
        infoStack.spacing = 3
        infoStack.translatesAutoresizingMaskIntoConstraints = false
        infoStack.setContentCompressionResistancePriority(.init(1), for: .horizontal)
        infoStack.setClippingResistancePriority(.init(1), for: .horizontal)

        addSubview(iconView)
        addSubview(infoStack)
        addSubview(revealButton)
        setContentCompressionResistancePriority(.init(1), for: .horizontal)

        NSLayoutConstraint.activate([
            iconView.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            iconView.centerYAnchor.constraint(equalTo: centerYAnchor),
            iconView.widthAnchor.constraint(equalToConstant: 36),
            iconView.heightAnchor.constraint(equalToConstant: 36),

            revealButton.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            revealButton.centerYAnchor.constraint(equalTo: centerYAnchor),

            infoStack.topAnchor.constraint(equalTo: topAnchor, constant: 10),
            infoStack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -10),
            infoStack.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 12),
            infoStack.trailingAnchor.constraint(equalTo: revealButton.leadingAnchor, constant: -12),

            titleLabel.trailingAnchor.constraint(lessThanOrEqualTo: infoStack.trailingAnchor),
            whatLabel.trailingAnchor.constraint(lessThanOrEqualTo: infoStack.trailingAnchor),
            pathLabel.trailingAnchor.constraint(lessThanOrEqualTo: infoStack.trailingAnchor),
            riskLabel.trailingAnchor.constraint(lessThanOrEqualTo: infoStack.trailingAnchor)
        ])
        updateLayerColors()
    }

    private static func configureSingleLine(_ label: NSTextField, font: NSFont, color: NSColor, breakMode: NSLineBreakMode) {
        label.font = font
        label.textColor = color
        label.usesSingleLineMode = true
        label.maximumNumberOfLines = 1
        label.lineBreakMode = breakMode
        label.cell?.truncatesLastVisibleLine = true
        label.setContentCompressionResistancePriority(.init(1), for: .horizontal)
        label.setContentHuggingPriority(.defaultLow, for: .horizontal)
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        updateLayerColors()
    }

    private func updateLayerColors() {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            layer?.backgroundColor = NSColor.controlBackgroundColor.cgColor
            layer?.borderColor = NSColor.separatorColor.cgColor
        }
    }

    required init?(coder: NSCoder) { nil }
}

// MARK: - Main Window Controller

final class MainWindowController: NSObject, NSWindowDelegate, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate {
    let window: NSWindow
    let tabControl = NSSegmentedControl()
    let searchField = NSSearchField()
    let hideAppleCheckbox = NSButton(checkboxWithTitle: "Apple Sistemini Gizle", target: nil, action: nil)
    let refreshButton = NSButton(title: "Yenile", target: nil, action: nil)
    let dnsButton = NSButton(title: "DNS Temizle", target: nil, action: nil)
    let tableView = NSTableView()
    let detailCard = DetailCardView()
    let countLabel = NSTextField(labelWithString: "0 kayıt")
    let ipButton = NSButton(title: "Yerel IP: —", target: nil, action: nil)
    let statusLabel = NSTextField(labelWithString: "Hazır")

    private var currentTab: ScanTab = .listening
    private var allEntries: [PortEntry] = []
    private var filteredEntries: [PortEntry] = []
    private var iconCache: [String: NSImage] = [:]
    private lazy var fallbackIcon: NSImage = {
        let terminalPath = "/System/Applications/Utilities/Terminal.app"
        if FileManager.default.fileExists(atPath: terminalPath) {
            return NSWorkspace.shared.icon(forFile: terminalPath)
        }
        return NSImage(named: NSImage.applicationIconName) ?? NSImage()
    }()

    private var currentLocalIP: String?
    private var selectedEntryKey: String?
    private var isScanning = false

    override init() {
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 980, height: 600),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        super.init()
        setupWindow()
        setupUI()
    }

    private func setupWindow() {
        window.title = "Portgeç v0.2"
        window.minSize = NSSize(width: 780, height: 500)
        window.center()
        window.delegate = self
        window.isReleasedWhenClosed = false
    }

    private func setupUI() {
        guard let contentView = window.contentView else { return }

        // Top Bar
        tabControl.segmentCount = 2
        tabControl.setLabel("Dinleyen Portlar", forSegment: 0)
        tabControl.setLabel("Aktif Bağlantılar", forSegment: 1)
        tabControl.selectedSegment = 0
        tabControl.trackingMode = .selectOne
        tabControl.target = self
        tabControl.action = #selector(tabChanged)
        tabControl.setContentHuggingPriority(.required, for: .horizontal)

        searchField.placeholderString = "Port, uygulama, açıklama, PID veya IP ara…"
        searchField.delegate = self
        searchField.sendsSearchStringImmediately = true

        hideAppleCheckbox.target = self
        hideAppleCheckbox.action = #selector(filterCheckboxChanged)
        hideAppleCheckbox.font = .systemFont(ofSize: 12, weight: .medium)
        hideAppleCheckbox.setContentHuggingPriority(.required, for: .horizontal)

        refreshButton.bezelStyle = .rounded
        refreshButton.target = self
        refreshButton.action = #selector(refreshPorts)
        refreshButton.keyEquivalent = "r"
        refreshButton.keyEquivalentModifierMask = [.command]
        refreshButton.setContentHuggingPriority(.required, for: .horizontal)

        dnsButton.bezelStyle = .rounded
        dnsButton.target = self
        dnsButton.action = #selector(flushDNS)
        dnsButton.setContentHuggingPriority(.required, for: .horizontal)

        let topBar = NSStackView(views: [tabControl, searchField, hideAppleCheckbox, refreshButton, dnsButton])
        topBar.orientation = .horizontal
        topBar.spacing = 8
        topBar.alignment = .centerY
        topBar.translatesAutoresizingMaskIntoConstraints = false

        // Table View
        let columns: [(id: String, title: String, width: CGFloat, minWidth: CGFloat)] = [
            ("command", "Uygulama / Süreç", 275, 190),
            ("pid", "PID", 66, 56),
            ("endpoint", "Port", 150, 95),
            ("access", "Güvenlik & Protokol", 245, 200),
            ("actions", "İşlem", 185, 175)
        ]

        for colInfo in columns {
            let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(colInfo.id))
            col.title = colInfo.title
            col.width = colInfo.width
            col.minWidth = colInfo.minWidth
            if colInfo.id == "actions" {
                col.resizingMask = []
            } else {
                col.resizingMask = [.autoresizingMask, .userResizingMask]
            }
            tableView.addTableColumn(col)
        }

        tableView.rowHeight = 40
        tableView.usesAlternatingRowBackgroundColors = true
        tableView.style = .inset
        tableView.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        tableView.dataSource = self
        tableView.delegate = self
        tableView.doubleAction = #selector(rowDoubleClicked)
        tableView.target = self

        let scrollView = NSScrollView()
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.borderType = .bezelBorder
        scrollView.translatesAutoresizingMaskIntoConstraints = false

        // Detail Card (shown on selection)
        detailCard.isHidden = true
        detailCard.revealButton.target = self
        detailCard.revealButton.action = #selector(revealSelectedInFinder)
        detailCard.translatesAutoresizingMaskIntoConstraints = false

        let centerStack = NSStackView(views: [scrollView, detailCard])
        centerStack.orientation = .vertical
        centerStack.spacing = 8
        centerStack.alignment = .width
        centerStack.translatesAutoresizingMaskIntoConstraints = false

        // Bottom Bar
        countLabel.font = .systemFont(ofSize: 12, weight: .semibold)
        countLabel.textColor = .labelColor

        ipButton.bezelStyle = .inline
        ipButton.font = .monospacedDigitSystemFont(ofSize: 11.5, weight: .medium)
        ipButton.target = self
        ipButton.action = #selector(copyLocalIP)
        ipButton.toolTip = "Yerel IP adresini panoya kopyalamak için tıklayın"

        statusLabel.font = .systemFont(ofSize: 12, weight: .regular)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.alignment = .right
        statusLabel.lineBreakMode = .byTruncatingTail

        let bottomBar = NSStackView(views: [countLabel, NSView(), ipButton, statusLabel])
        bottomBar.orientation = .horizontal
        bottomBar.spacing = 12
        bottomBar.alignment = .centerY
        bottomBar.translatesAutoresizingMaskIntoConstraints = false

        contentView.addSubview(topBar)
        contentView.addSubview(centerStack)
        contentView.addSubview(bottomBar)

        NSLayoutConstraint.activate([
            searchField.widthAnchor.constraint(greaterThanOrEqualToConstant: 120),

            topBar.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 12),
            topBar.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 14),
            topBar.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -14),

            centerStack.topAnchor.constraint(equalTo: topBar.bottomAnchor, constant: 10),
            centerStack.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 14),
            centerStack.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -14),
            centerStack.bottomAnchor.constraint(equalTo: bottomBar.topAnchor, constant: -8),

            bottomBar.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            bottomBar.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            bottomBar.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -10),
            bottomBar.heightAnchor.constraint(equalToConstant: 22)
        ])
    }

    // MARK: - Tab & Filter Controls

    @objc private func tabChanged() {
        let nextTab = ScanTab(rawValue: tabControl.selectedSegment) ?? .listening
        guard nextTab != currentTab else { return }
        currentTab = nextTab
        selectedEntryKey = nil

        if let endpointCol = tableView.tableColumn(withIdentifier: NSUserInterfaceItemIdentifier("endpoint")) {
            if currentTab == .listening {
                endpointCol.title = "Port"
                endpointCol.width = 120
            } else {
                endpointCol.title = "Yerel Port → Uzak Adres"
                endpointCol.width = 235
            }
        }
        refreshPorts()
    }

    @objc private func filterCheckboxChanged() {
        applyFilter()
    }

    @objc func focusSearch() {
        window.makeFirstResponder(searchField)
    }

    // MARK: - On-Demand Scanning (0.0% Idle CPU)

    @objc func refreshPorts() {
        guard !isScanning else { return }
        isScanning = true
        refreshButton.isEnabled = false
        tabControl.isEnabled = false
        let tab = currentTab
        setStatus(tab == .listening ? "Portlar taranıyor…" : "Bağlantılar taranıyor…")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let psMap = ProcessInspector.collectPsPaths()
            let wifiIP = ProcessInspector.localWiFiIPv4()
            let entries: [PortEntry]

            switch tab {
            case .listening:
                let tcpOut = Self.runLsof(args: ["-nP", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-F", "pcPn"])
                let udpOut = Self.runLsof(args: ["-nP", "+c", "0", "-iUDP", "-F", "pcPn"])
                entries = Self.parseListeningLsof(tcpOutput: tcpOut, udpOutput: udpOut, psMap: psMap)
            case .established:
                let estOut = Self.runLsof(args: ["-nP", "+c", "0", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pcPn"])
                entries = Self.parseEstablishedLsof(output: estOut, psMap: psMap)
            }

            DispatchQueue.main.async {
                guard let self = self else { return }
                self.currentLocalIP = wifiIP
                if let ip = wifiIP {
                    self.ipButton.title = "Yerel IP: \(ip)"
                    self.ipButton.isEnabled = true
                } else {
                    self.ipButton.title = "Yerel IP: Bağlı değil"
                    self.ipButton.isEnabled = false
                }
                self.allEntries = entries
                self.applyFilter()
                self.isScanning = false
                self.refreshButton.isEnabled = true
                self.tabControl.isEnabled = true
                self.setStatus("Son güncelleme: \(Self.timeStamp())")
            }
        }
    }

    private static func runLsof(args: [String]) -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        proc.arguments = args
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            let data = outPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            return String(decoding: data, as: UTF8.self)
        } catch {
            return ""
        }
    }

    private static func isLocalAddress(_ addr: String) -> Bool {
        addr == "127.0.0.1" || addr == "[::1]" || addr == "localhost"
            || addr.hasPrefix("127.") || addr.hasPrefix("[fe80:")
    }

    private static func parseListeningLsof(tcpOutput: String, udpOutput: String, psMap: [pid_t: String]) -> [PortEntry] {
        var map: [String: PortEntry] = [:]
        var pathCache: [pid_t: String] = [:]

        func processChunk(_ raw: String, defaultProto: String) {
            var currentPID: pid_t = 0
            var currentCmd = ""
            var currentProto = defaultProto

            for lineSub in raw.split(separator: "\n") {
                guard let tag = lineSub.first else { continue }
                let val = String(lineSub.dropFirst())
                switch tag {
                case "p":
                    currentPID = pid_t(val) ?? 0
                case "c":
                    currentCmd = Self.unescapeLsofCommand(val)
                case "P":
                    currentProto = val
                case "n":
                    if currentPID <= 0 { continue }
                    if val.contains("->") || val.hasSuffix(":*") { continue }
                    guard let colon = val.lastIndex(of: ":") else { continue }
                    let addr = String(val[..<colon])
                    let portStr = String(val[val.index(after: colon)...])
                    guard let port = Int(portStr), port > 0 else { continue }

                    let isPublic = !Self.isLocalAddress(addr)
                    let key = "L-\(currentPID)-\(port)"

                    if var existing = map[key] {
                        if isPublic { existing.isPublic = true }
                        if !existing.proto.contains(currentProto) {
                            existing.proto = "\(existing.proto)/\(currentProto)"
                        }
                        existing.addresses.insert(addr)
                        map[key] = existing
                    } else {
                        let cmd = currentCmd.isEmpty ? "Bilinmeyen" : currentCmd
                        let execPath = pathCache[currentPID] ?? {
                            let p = ProcessInspector.resolveExecPath(pid: currentPID, command: cmd, psMap: psMap)
                            pathCache[currentPID] = p
                            return p
                        }()
                        let info = ProcessInspector.classify(command: cmd, port: port, execPath: execPath)
                        map[key] = PortEntry(
                            key: key,
                            port: port,
                            remoteEndpoint: "",
                            command: cmd,
                            pid: currentPID,
                            proto: currentProto,
                            isPublic: isPublic,
                            addresses: [addr],
                            execPath: execPath,
                            explanation: info.explanation,
                            isAppleSystem: info.isAppleSystem
                        )
                    }
                default:
                    break
                }
            }
        }

        processChunk(tcpOutput, defaultProto: "TCP")
        processChunk(udpOutput, defaultProto: "UDP")

        return map.values.sorted {
            if $0.port != $1.port { return $0.port < $1.port }
            return $0.pid < $1.pid
        }
    }

    private static func parseEstablishedLsof(output: String, psMap: [pid_t: String]) -> [PortEntry] {
        var map: [String: PortEntry] = [:]
        var pathCache: [pid_t: String] = [:]

        var currentPID: pid_t = 0
        var currentCmd = ""
        var currentProto = "TCP"

        for lineSub in output.split(separator: "\n") {
            guard let tag = lineSub.first else { continue }
            let val = String(lineSub.dropFirst())
            switch tag {
            case "p":
                currentPID = pid_t(val) ?? 0
            case "c":
                currentCmd = Self.unescapeLsofCommand(val)
            case "P":
                currentProto = val
            case "n":
                if currentPID <= 0 { continue }
                guard let arrowRange = val.range(of: "->") else { continue }
                let localPart = String(val[..<arrowRange.lowerBound])
                let remotePart = String(val[arrowRange.upperBound...])

                guard let localColon = localPart.lastIndex(of: ":") else { continue }
                let localAddr = String(localPart[..<localColon])
                let localPortStr = String(localPart[localPart.index(after: localColon)...])
                guard let localPort = Int(localPortStr), localPort > 0 else { continue }

                let remoteAddr: String
                if let rColon = remotePart.lastIndex(of: ":") {
                    remoteAddr = String(remotePart[..<rColon])
                } else {
                    remoteAddr = remotePart
                }

                let isPublic = !(Self.isLocalAddress(localAddr) && Self.isLocalAddress(remoteAddr))
                let key = "E-\(currentPID)-\(localPort)-\(remotePart)"
                if map[key] != nil { continue }

                let cmd = currentCmd.isEmpty ? "Bilinmeyen" : currentCmd
                let execPath = pathCache[currentPID] ?? {
                    let p = ProcessInspector.resolveExecPath(pid: currentPID, command: cmd, psMap: psMap)
                    pathCache[currentPID] = p
                    return p
                }()
                let info = ProcessInspector.classify(command: cmd, port: localPort, execPath: execPath)

                map[key] = PortEntry(
                    key: key,
                    port: localPort,
                    remoteEndpoint: remotePart,
                    command: cmd,
                    pid: currentPID,
                    proto: currentProto,
                    isPublic: isPublic,
                    addresses: [localAddr, remotePart],
                    execPath: execPath,
                    explanation: info.explanation,
                    isAppleSystem: info.isAppleSystem
                )
            default:
                break
            }
        }

        return map.values.sorted {
            let cmp = $0.command.localizedCaseInsensitiveCompare($1.command)
            if cmp != .orderedSame { return cmp == .orderedAscending }
            if $0.pid != $1.pid { return $0.pid < $1.pid }
            return $0.port < $1.port
        }
    }

    private static func unescapeLsofCommand(_ raw: String) -> String {
        guard raw.contains("\\x") else { return raw }
        var bytes: [UInt8] = []
        var idx = raw.startIndex
        while idx < raw.endIndex {
            if raw[idx] == "\\",
               let xIdx = raw.index(idx, offsetBy: 1, limitedBy: raw.endIndex),
               xIdx < raw.endIndex, raw[xIdx] == "x",
               let hexEnd = raw.index(idx, offsetBy: 4, limitedBy: raw.endIndex) {
                let hex = raw[raw.index(after: xIdx)..<hexEnd]
                if let byte = UInt8(hex, radix: 16) {
                    bytes.append(byte)
                    idx = hexEnd
                    continue
                }
            }
            for b in String(raw[idx]).utf8 { bytes.append(b) }
            idx = raw.index(after: idx)
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    // MARK: - Icon Lookup

    private func icon(for item: PortEntry) -> NSImage {
        let cacheKey = item.execPath.isEmpty ? "pid:\(item.pid):\(item.command)" : item.execPath
        if let cached = iconCache[cacheKey] {
            return cached
        }

        var resolved: NSImage?
        if let runningIcon = NSRunningApplication(processIdentifier: item.pid)?.icon {
            resolved = runningIcon
        } else if let bundlePath = ProcessInspector.appBundlePath(from: item.execPath),
                  FileManager.default.fileExists(atPath: bundlePath) {
            resolved = NSWorkspace.shared.icon(forFile: bundlePath)
        } else if !item.execPath.isEmpty, FileManager.default.fileExists(atPath: item.execPath) {
            resolved = NSWorkspace.shared.icon(forFile: item.execPath)
        }

        let finalIcon = resolved ?? fallbackIcon
        iconCache[cacheKey] = finalIcon
        return finalIcon
    }

    // MARK: - Filtering & Selection

    private func applyFilter() {
        let hideApple = (hideAppleCheckbox.state == .on)
        let q = searchField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        filteredEntries = allEntries.filter { item in
            if hideApple && item.isAppleSystem { return false }
            guard !q.isEmpty else { return true }

            if ":\(item.port)".contains(q) { return true }
            if item.remoteEndpoint.lowercased().contains(q) { return true }
            if item.command.lowercased().contains(q) { return true }
            if item.explanation.lowercased().contains(q) { return true }
            if item.execPath.lowercased().contains(q) { return true }
            if String(item.pid).contains(q) { return true }
            if item.proto.lowercased().contains(q) { return true }
            if item.isAppleSystem && "apple sistemi".contains(q) { return true }
            if item.isPublic && "wi-fi'a açık ağa açık".contains(q) { return true }
            if !item.isPublic && "sadece bu mac yerel localhost".contains(q) { return true }
            for addr in item.addresses where addr.lowercased().contains(q) { return true }
            return false
        }

        tableView.reloadData()

        if let prevKey = selectedEntryKey,
           let newIdx = filteredEntries.firstIndex(where: { $0.key == prevKey }) {
            tableView.selectRowIndexes(IndexSet(integer: newIdx), byExtendingSelection: false)
        } else {
            selectedEntryKey = nil
        }
        updateDetailCard()

        let noun = (currentTab == .listening) ? "dinlenen port" : "aktif bağlantı"
        if filteredEntries.count == allEntries.count {
            countLabel.stringValue = "Toplam \(allEntries.count) \(noun)"
        } else {
            countLabel.stringValue = "\(filteredEntries.count) / \(allEntries.count) \(noun)"
        }
    }

    func controlTextDidChange(_ obj: Notification) {
        applyFilter()
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        let row = tableView.selectedRow
        if row >= 0 && row < filteredEntries.count {
            selectedEntryKey = filteredEntries[row].key
        } else {
            selectedEntryKey = nil
        }
        updateDetailCard()
    }

    private func updateDetailCard() {
        let row = tableView.selectedRow
        guard row >= 0, row < filteredEntries.count else {
            detailCard.isHidden = true
            return
        }
        let item = filteredEntries[row]
        detailCard.isHidden = false
        detailCard.iconView.image = icon(for: item)

        if currentTab == .listening {
            detailCard.titleLabel.stringValue = "\(item.command) (PID \(item.pid)) — :\(item.port) (\(item.proto))"
        } else {
            detailCard.titleLabel.stringValue = "\(item.command) (PID \(item.pid)) — :\(item.port) → \(item.remoteEndpoint)"
        }

        detailCard.whatLabel.stringValue = "Ne işe yarar? \(item.explanation)"
        if item.execPath.isEmpty {
            let hiddenMsg = "Dosya yolu: Sistem tarafından gizli / erişilemiyor"
            detailCard.pathLabel.stringValue = hiddenMsg
            detailCard.pathLabel.toolTip = hiddenMsg
            detailCard.revealButton.isEnabled = false
        } else {
            detailCard.pathLabel.stringValue = item.execPath
            detailCard.pathLabel.toolTip = item.execPath
            detailCard.revealButton.isEnabled = FileManager.default.fileExists(atPath: item.execPath)
        }

        if !item.isPublic {
            detailCard.riskLabel.stringValue = "Risk durumu: Sadece bu bilgisayardan erişilebilir, dışarıya kapalı."
            detailCard.riskLabel.textColor = .systemGreen
        } else if currentTab == .listening {
            detailCard.riskLabel.stringValue = "Risk durumu: Aynı Wi-Fi ağındaki cihazlar görebilir."
            detailCard.riskLabel.textColor = .systemOrange
        } else {
            detailCard.riskLabel.stringValue = "Risk durumu: Dış sunucuyla (\(item.remoteEndpoint)) aktif bağlantı halinde."
            detailCard.riskLabel.textColor = .systemOrange
        }
    }

    private func canOpenInBrowser(_ item: PortEntry) -> Bool {
        currentTab == .listening && item.proto.contains("TCP") && !item.isAppleSystem
    }

    private func setStatus(_ message: String) {
        statusLabel.stringValue = message
    }

    private static func timeStamp() -> String {
        var t = time(nil)
        var tm = tm()
        localtime_r(&t, &tm)
        return String(format: "%02d:%02d:%02d", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }

    // MARK: - Actions

    @objc private func revealSelectedInFinder() {
        let row = tableView.selectedRow
        guard row >= 0, row < filteredEntries.count else { return }
        let execPath = filteredEntries[row].execPath
        guard !execPath.isEmpty else { return }
        let targetPath = ProcessInspector.appBundlePath(from: execPath) ?? execPath
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: targetPath)])
    }

    @objc private func copyLocalIP() {
        guard let ip = currentLocalIP else { return }
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(ip, forType: .string)
        ipButton.title = "Yerel IP: Kopyalandı ✓"
        setStatus("Panoya kopyalandı: \(ip)")

        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            guard let self = self, let current = self.currentLocalIP else { return }
            self.ipButton.title = "Yerel IP: \(current)"
        }
    }

    @objc private func rowDoubleClicked() {
        let row = tableView.clickedRow
        guard row >= 0, row < filteredEntries.count else { return }
        let item = filteredEntries[row]
        guard canOpenInBrowser(item) else { return }
        openInBrowser(port: item.port)
    }

    @objc private func openButtonClicked(_ sender: NSButton) {
        let row = sender.tag
        guard row >= 0, row < filteredEntries.count else { return }
        let item = filteredEntries[row]
        guard canOpenInBrowser(item) else { return }
        openInBrowser(port: item.port)
    }

    private func openInBrowser(port: Int) {
        guard let url = URL(string: "http://localhost:\(port)") else { return }
        NSWorkspace.shared.open(url)
        setStatus("Tarayıcıda açıldı: http://localhost:\(port)")
    }

    @objc private func killButtonClicked(_ sender: NSButton) {
        let row = sender.tag
        guard row >= 0, row < filteredEntries.count else { return }
        let entry = filteredEntries[row]

        if entry.isAppleSystem {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "\(entry.command) Kapatılsın mı?"
            alert.informativeText = "Bu bir macOS sistem servisidir. Kapatırsanız AirDrop/AirPlay gibi özellikler geçici olarak durabilir. Devam edilsin mi?"
            alert.addButton(withTitle: "Devam Et")
            alert.addButton(withTitle: "Vazgeç")
            alert.beginSheetModal(for: window) { [weak self] response in
                if response == .alertFirstButtonReturn {
                    self?.terminateProcess(entry: entry)
                }
            }
            return
        }

        terminateProcess(entry: entry)
    }

    private func terminateProcess(entry: PortEntry) {
        let pid = entry.pid
        setStatus("\(entry.command) (PID \(pid)) kapatılıyor…")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if Darwin.kill(pid, SIGTERM) != 0 {
                let err = errno
                if err == EPERM {
                    self?.killWithAdminPrivileges(pid: pid, name: entry.command)
                } else if err == ESRCH {
                    DispatchQueue.main.async {
                        self?.setStatus("\(entry.command) zaten kapanmış")
                        self?.refreshPorts()
                    }
                } else {
                    DispatchQueue.main.async {
                        self?.setStatus("Kapatma hatası (kod: \(err))")
                    }
                }
                return
            }

            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.3) { [weak self] in
                if Darwin.kill(pid, 0) == 0 {
                    if Darwin.kill(pid, SIGKILL) != 0 && errno == EPERM {
                        self?.killWithAdminPrivileges(pid: pid, name: entry.command)
                        return
                    }
                }
                DispatchQueue.main.async {
                    self?.setStatus("\(entry.command) (:\(entry.port)) kapatıldı")
                    self?.refreshPorts()
                }
            }
        }
    }

    private func killWithAdminPrivileges(pid: pid_t, name: String) {
        let script = "do shell script \"kill -9 \(pid)\" with administrator privileges"
        let ok = Self.runOsascript(script)
        DispatchQueue.main.async { [weak self] in
            if ok {
                self?.setStatus("\(name) (PID \(pid)) yönetici yetkisiyle kapatıldı")
                self?.refreshPorts()
            } else {
                self?.setStatus("İşlem iptal edildi veya yetki verilmedi")
            }
        }
    }

    @objc private func flushDNS() {
        dnsButton.isEnabled = false
        setStatus("DNS önbelleği temizleniyor…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let script = "do shell script \"dscacheutil -flushcache; killall -HUP mDNSResponder\" with administrator privileges"
            let ok = Self.runOsascript(script)
            DispatchQueue.main.async {
                self?.dnsButton.isEnabled = true
                self?.setStatus(ok ? "DNS önbelleği temizlendi" : "DNS temizleme iptal edildi")
            }
        }
    }

    private static func runOsascript(_ script: String) -> Bool {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus == 0
        } catch {
            return false
        }
    }

    // MARK: - NSTableViewDataSource & Delegate

    func numberOfRows(in tableView: NSTableView) -> Int {
        filteredEntries.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard row < filteredEntries.count, let colID = tableColumn?.identifier.rawValue else { return nil }
        let item = filteredEntries[row]

        switch colID {
        case "command":
            let identifier = NSUserInterfaceItemIdentifier("AppCell")
            let cell = (tableView.makeView(withIdentifier: identifier, owner: nil) as? AppCellView) ?? {
                let v = AppCellView()
                v.identifier = identifier
                return v
            }()
            cell.iconView.image = icon(for: item)
            cell.titleField.stringValue = item.command
            cell.subtitleField.stringValue = item.explanation
            cell.toolTip = item.execPath.isEmpty ? "\(item.command) — \(item.explanation)" : "\(item.command)\n\(item.explanation)\n\(item.execPath)"
            return cell

        case "pid":
            let cell = makeTextCell(id: colID, font: .monospacedDigitSystemFont(ofSize: 12, weight: .regular), color: .secondaryLabelColor)
            cell.textField?.stringValue = "\(item.pid)"
            return cell

        case "endpoint":
            let font: NSFont = (currentTab == .listening)
                ? .monospacedDigitSystemFont(ofSize: 13, weight: .bold)
                : .monospacedDigitSystemFont(ofSize: 11.5, weight: .medium)
            let cell = makeTextCell(id: colID, font: font, color: .controlAccentColor)
            if currentTab == .listening {
                cell.textField?.stringValue = ":\(item.port)"
                cell.textField?.toolTip = "Adresler: \(item.addresses.sorted().joined(separator: ", "))"
            } else {
                let text = ":\(item.port) → \(item.remoteEndpoint)"
                cell.textField?.stringValue = text
                cell.textField?.toolTip = text
            }
            return cell

        case "access":
            let identifier = NSUserInterfaceItemIdentifier("BadgeCell")
            let badge = (tableView.makeView(withIdentifier: identifier, owner: nil) as? BadgeCellView) ?? {
                let v = BadgeCellView()
                v.identifier = identifier
                return v
            }()

            badge.protoField.stringValue = " \(item.proto) "
            badge.protoField.layer?.backgroundColor = NSColor.quaternaryLabelColor.cgColor
            badge.protoField.textColor = .secondaryLabelColor

            if item.isAppleSystem {
                badge.systemBadge.isHidden = false
                badge.systemBadge.stringValue = " Apple Sistemi "
                badge.systemBadge.layer?.backgroundColor = NSColor.systemBlue.withAlphaComponent(0.16).cgColor
                badge.systemBadge.textColor = .systemBlue
            } else {
                badge.systemBadge.isHidden = true
            }

            if item.isPublic {
                badge.scopeBadge.stringValue = (currentTab == .listening) ? " Wi-Fi'a Açık " : " Dış Ağ "
                badge.scopeBadge.layer?.backgroundColor = NSColor.systemOrange.withAlphaComponent(0.16).cgColor
                badge.scopeBadge.textColor = .systemOrange
            } else {
                badge.scopeBadge.stringValue = " Sadece Bu Mac "
                badge.scopeBadge.layer?.backgroundColor = NSColor.systemGreen.withAlphaComponent(0.16).cgColor
                badge.scopeBadge.textColor = .systemGreen
            }
            return badge

        case "actions":
            let identifier = NSUserInterfaceItemIdentifier("ActionCell")
            let actionCell = (tableView.makeView(withIdentifier: identifier, owner: nil) as? ActionCellView) ?? {
                let v = ActionCellView()
                v.identifier = identifier
                return v
            }()
            let showOpen = canOpenInBrowser(item)
            actionCell.openButton.isHidden = !showOpen
            actionCell.openButton.isEnabled = showOpen
            actionCell.openButton.tag = row
            actionCell.openButton.target = self
            actionCell.openButton.action = #selector(openButtonClicked(_:))

            actionCell.killButton.tag = row
            actionCell.killButton.target = self
            actionCell.killButton.action = #selector(killButtonClicked(_:))
            return actionCell

        default:
            return nil
        }
    }

    private func makeTextCell(id: String, font: NSFont, color: NSColor) -> NSTableCellView {
        let identifier = NSUserInterfaceItemIdentifier("Cell_\(id)")
        if let existing = tableView.makeView(withIdentifier: identifier, owner: nil) as? NSTableCellView {
            existing.textField?.font = font
            existing.textField?.textColor = color
            return existing
        }
        let cell = NSTableCellView()
        cell.identifier = identifier
        let tf = NSTextField(labelWithString: "")
        tf.font = font
        tf.textColor = color
        tf.lineBreakMode = .byTruncatingMiddle
        tf.translatesAutoresizingMaskIntoConstraints = false
        cell.addSubview(tf)
        cell.textField = tf
        NSLayoutConstraint.activate([
            tf.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 4),
            tf.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
            tf.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
        ])
        return cell
    }
}

// MARK: - AppDelegate

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var mainController: MainWindowController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        let controller = MainWindowController()
        mainController = controller
        controller.window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        controller.refreshPorts()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        // App Menu
        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "Portgeç Hakkında", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Portgeç'ten Çık", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu

        // Edit Menu
        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "Düzen")
        editMenu.addItem(withTitle: "Kes", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Kopyala", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Yapıştır", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Tümünü Seç", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        // View Menu
        let viewMenuItem = NSMenuItem()
        mainMenu.addItem(viewMenuItem)
        let viewMenu = NSMenu(title: "Görünüm")
        viewMenu.addItem(withTitle: "Yenile", action: #selector(MainWindowController.refreshPorts), keyEquivalent: "r")
        viewMenu.addItem(withTitle: "Ara", action: #selector(MainWindowController.focusSearch), keyEquivalent: "f")
        viewMenuItem.submenu = viewMenu

        NSApp.mainMenu = mainMenu
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
