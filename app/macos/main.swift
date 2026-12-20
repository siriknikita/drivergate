// DriverGate for Mac: a native window that shows the DriverGate page.
// The checking engine runs inside the page (WebAssembly); files never leave the computer.
import AppKit
import UniformTypeIdentifiers
import WebKit

/// The Mac's preferred language decides the app's own few words (menus, file picker).
let prefersUkrainian = Locale.preferredLanguages.first?.lowercased().hasPrefix("uk") ?? false
func L(_ english: String, _ ukrainian: String) -> String { prefersUkrainian ? ukrainian : english }

final class AppDelegate: NSObject, NSApplicationDelegate, WKUIDelegate, WKNavigationDelegate {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var indexURL: URL?

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMenu()
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        // Lets the page hide "Download" buttons, which a plain app window cannot save.
        config.userContentController.addUserScript(WKUserScript(
            source: "window.DriverGateApp = true;", injectionTime: .atDocumentStart, forMainFrameOnly: true))
        webView = WKWebView(frame: .zero, configuration: config)
        webView.uiDelegate = self
        webView.navigationDelegate = self

        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 720, height: 860),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered, defer: false)
        window.title = "DriverGate"
        window.minSize = NSSize(width: 560, height: 620)
        window.contentView = webView
        window.center()
        window.setFrameAutosaveName("DriverGateMainWindow")
        window.makeKeyAndOrderFront(nil)

        guard let site = Bundle.main.resourceURL?.appendingPathComponent("site", isDirectory: true) else { return }
        let index = site.appendingPathComponent("index.html")
        indexURL = index
        webView.loadFileURL(index, allowingReadAccessTo: site)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    // "Choose a file" in the page opens the standard Mac file picker.
    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        // Only driver files can be picked (.sys, and .bin for downloaded copies); everything else is greyed out.
        panel.allowedContentTypes = ["sys", "bin"].compactMap { UTType(filenameExtension: $0) }
        panel.allowsOtherFileTypes = false
        panel.prompt = parameters.allowsMultipleSelection
            ? L("Check", "Перевірити") : L("Check This File", "Перевірити цей файл")
        panel.beginSheetModal(for: window) { response in
            completionHandler(response == .OK ? panel.urls : nil)
        }
    }

    // The window only ever shows the DriverGate page. Anything else (for example a
    // file dropped outside the drop area) is ignored instead of being opened.
    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let target = navigationAction.request.url?.standardizedFileURL
        decisionHandler(target != nil && target == indexURL?.standardizedFileURL ? .allow : .cancel)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        runSelfTestIfRequested()
    }

    // DRIVERGATE_SELFTEST_FILE=<driver> [DRIVERGATE_SELFTEST_ORIGINAL=<driver>] DRIVERGATE_SELFTEST_OUT=<png>
    // runs the normal flow inside this window, saves a picture of the result and quits.
    private func runSelfTestIfRequested() {
        let env = ProcessInfo.processInfo.environment
        guard let out = env["DRIVERGATE_SELFTEST_OUT"] else { return }
        if let example = env["DRIVERGATE_SELFTEST_EXAMPLE"] {
            webView.callAsyncJavaScript(
                "return await window.DriverGateRunExample(key, lang);",
                arguments: ["key": example, "lang": env["DRIVERGATE_SELFTEST_LANG"] ?? NSNull()],
                in: nil, in: .page
            ) { result in self.finishSelfTest(result, out: out) }
            return
        }
        guard let path = env["DRIVERGATE_SELFTEST_FILE"] else { return }
        func encoded(_ p: String) -> (String, String)? {
            guard let data = FileManager.default.contents(atPath: p) else { return nil }
            return ((p as NSString).lastPathComponent, data.base64EncodedString())
        }
        guard let file = encoded(path) else {
            print("self-test error: cannot read \(path)")
            NSApp.terminate(nil)
            return
        }
        let original = env["DRIVERGATE_SELFTEST_ORIGINAL"].flatMap(encoded)
        webView.callAsyncJavaScript(
            "return await window.DriverGateSelfTest(n, b, on, ob, lang);",
            arguments: [
                "n": file.0, "b": file.1, "on": original?.0 ?? NSNull(), "ob": original?.1 ?? NSNull(),
                "lang": env["DRIVERGATE_SELFTEST_LANG"] ?? NSNull(),
            ],
            in: nil, in: .page
        ) { result in self.finishSelfTest(result, out: out) }
    }

    private func finishSelfTest(_ result: Result<Any, Error>, out: String) {
        if case .success(let headline) = result { print("result: \(headline)") }
        if case .failure(let error) = result { print("self-test error: \(error)") }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
            self.webView.takeSnapshot(with: nil) { image, _ in
                if let tiff = image?.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
                   let png = rep.representation(using: .png, properties: [:]) {
                    try? png.write(to: URL(fileURLWithPath: out))
                }
                NSApp.terminate(nil)
            }
        }
    }

    private func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: L("About DriverGate", "Про DriverGate"), action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: L("Hide DriverGate", "Сховати DriverGate"), action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(withTitle: L("Quit DriverGate", "Закрити DriverGate"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        main.addItem(appItem)
        let editItem = NSMenuItem()
        let edit = NSMenu(title: L("Edit", "Редагування"))
        edit.addItem(withTitle: L("Copy", "Копіювати"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: L("Select All", "Виділити все"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit
        main.addItem(editItem)
        let windowItem = NSMenuItem()
        let windowMenu = NSMenu(title: L("Window", "Вікно"))
        windowMenu.addItem(withTitle: L("Close", "Закрити вікно"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowMenu.addItem(withTitle: L("Minimize", "Згорнути"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowItem.submenu = windowMenu
        main.addItem(windowItem)
        NSApp.mainMenu = main
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
