import AppKit
import SwiftUI

// 离屏渲染工具：把各标签页渲染成 PNG，用于检查布局（开发验证用）

let base = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let state = AppState()
let samples = ["user-sign.pem", "user-enc.pem", "demo.crl", "rsa-roots.pem"]
var urls: [URL] = []
for name in samples {
    let url = base.appendingPathComponent("Samples").appendingPathComponent(name)
    if FileManager.default.fileExists(atPath: url.path) {
        urls.append(url)
    }
}
state.load(urls: urls)

let outputDirectory = base.appendingPathComponent("Build/renders")
try? FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)

@MainActor
func renderAll() {
    guard let signatureItem = state.documents.first(where: { $0.analysis?.kind == .signature }),
          let signatureCert = signatureItem.certificate,
          let analysis = signatureItem.analysis else {
        print("缺少证书样本")
        return
    }
    guard let crl = state.documents.first(where: { $0.kind == .crl })?.crl else {
        print("缺少 CRL 样本")
        return
    }

    render("01-overview") {
        CertificateOverviewView(cert: signatureCert, analysis: analysis)
    }
    render("02-structure") {
        CertificateStructureView(cert: signatureCert)
    }
    render("03-extensions") {
        ExtensionsView(extensions: signatureCert.extensions)
    }
    render("04-compliance") {
        ComplianceView(analysis: analysis)
    }
    render("05-names") {
        NamesView(cert: signatureCert)
    }
    render("06-asn1") {
        ASN1View(der: signatureItem.document.der)
    }
    render("07-hex") {
        HexView(der: signatureItem.document.der)
    }
    render("08-crl-overview") {
        CRLOverviewView(crl: crl)
    }
    render("09-crl-revoked") {
        RevokedListView(crl: crl)
    }
    render("10-compare") {
        CompareView(anchor: signatureItem).environmentObject(state)
    }
    render("11-empty") {
        EmptyStateView(isTargeted: false)
            .environmentObject(AppState())
            .frame(width: 800, height: 440)
    }
}

@MainActor
func render<V: View>(_ name: String, width: CGFloat = 900, @ViewBuilder content: () -> V) {
    let view = content()
        .frame(width: width, alignment: .topLeading)
        .background(Color(nsColor: .windowBackgroundColor))
        .padding(16)
    let renderer = ImageRenderer(content: view)
    renderer.scale = 2
    guard let cgImage = renderer.cgImage else {
        print("✗ \(name)：渲染失败")
        return
    }
    let representation = NSBitmapImageRep(cgImage: cgImage)
    guard let data = representation.representation(using: .png, properties: [:]) else {
        print("✗ \(name)：PNG 编码失败")
        return
    }
    let url = outputDirectory.appendingPathComponent("\(name).png")
    do {
        try data.write(to: url)
        print("✓ \(url.path)")
    } catch {
        print("✗ \(name)：\(error.localizedDescription)")
    }
}

NSApplication.shared.setActivationPolicy(.prohibited)

Task { @MainActor in
    renderAll()
    exit(0)
}
RunLoop.main.run()
