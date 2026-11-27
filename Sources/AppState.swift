import Foundation
import AppKit
import UniformTypeIdentifiers

/// 主界面状态：已加载的文档、当前选中项、比对选择
final class AppState: ObservableObject {
    @Published var documents: [DocumentItem] = []
    @Published var selectedID: UUID?
    @Published var errorMessage: String?
    @Published var compareLeftID: UUID?
    @Published var compareRightID: UUID?

    var selectedItem: DocumentItem? {
        documents.first { $0.id == selectedID }
    }

    func load(urls: [URL]) {
        guard !urls.isEmpty else { return }
        var failed: [String] = []
        var firstNewID: UUID?
        for url in urls {
            do {
                let loaded = try DocumentLoader.loadFile(url: url)
                for document in loaded {
                    let item = DocumentItem(document: document, analysis: document.certificate.map { ComplianceAnalyzer.analyze($0) })
                    documents.append(item)
                    if firstNewID == nil { firstNewID = item.id }
                }
            } catch {
                failed.append("\(url.lastPathComponent)：\(error.localizedDescription)")
            }
        }
        if let firstNewID = firstNewID {
            selectedID = firstNewID
            autoPairIfPossible()
        }
        if !failed.isEmpty {
            errorMessage = "部分文件无法解析：\n" + failed.joined(separator: "\n")
        } else {
            errorMessage = nil
        }
    }

    func loadClipboard() {
        let pasteboard = NSPasteboard.general
        guard let text = pasteboard.string(forType: .string) else {
            errorMessage = "剪贴板里没有文本内容"
            return
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            errorMessage = "剪贴板内容为空"
            return
        }
        do {
            let data: Data
            if trimmed.contains("-----BEGIN") {
                data = Data(trimmed.utf8)
            } else if let decoded = Data(base64Encoded: trimmed, options: .ignoreUnknownCharacters) {
                data = decoded
            } else {
                data = Data(trimmed.utf8)
            }
            let loaded = try DocumentLoader.load(data: data, fileName: "剪贴板内容")
            for document in loaded {
                let item = DocumentItem(document: document, analysis: document.certificate.map { ComplianceAnalyzer.analyze($0) })
                documents.append(item)
                if selectedID == nil { selectedID = item.id }
            }
            autoPairIfPossible()
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func remove(id: UUID) {
        documents.removeAll { $0.id == id }
        if selectedID == id {
            selectedID = documents.first?.id
        }
        if compareLeftID == id { compareLeftID = nil }
        if compareRightID == id { compareRightID = nil }
    }

    func clear() {
        documents = []
        selectedID = nil
        compareLeftID = nil
        compareRightID = nil
        errorMessage = nil
    }

    /// 若已加载一对签名/加密证书，自动填入比对选择
    private func autoPairIfPossible() {
        guard compareLeftID == nil || compareRightID == nil else { return }
        let pair = PairFinder.findPair(in: documents)
        if let signature = pair.signature, let encryption = pair.encryption {
            compareLeftID = signature.id
            compareRightID = encryption.id
        }
    }
}

/// 已加载文档 + 预计算的合规分析
struct DocumentItem: Identifiable {
    let id = UUID()
    let document: LoadedDocument
    let analysis: CertificateAnalysis?

    var fileName: String { document.displayName }
    var kind: DocumentKind { document.kind }
    var certificate: X509Certificate? { document.certificate }
    var crl: X509CRL? { document.crl }

    var title: String {
        if let cert = certificate {
            return cert.subject.commonName ?? cert.subject.encodedString
        }
        if let crl = crl {
            return crl.issuer.commonName ?? "CRL"
        }
        return fileName
    }

    var subtitle: String {
        if let cert = certificate {
            let kind = analysis?.kind.title ?? "证书"
            return "\(kind) · \(cert.spki.isSM2 ? "SM2" : cert.spki.algorithmName)"
        }
        if let crl = crl {
            return "CRL · \(crl.revokedEntries.count) 条撤销记录"
        }
        return ""
    }

    var iconName: String {
        kind == .crl ? "list.bullet.rectangle" : "checkmark.seal"
    }
}

enum PairFinder {
    static func findPair(in documents: [DocumentItem]) -> (signature: DocumentItem?, encryption: DocumentItem?) {
        var signature: DocumentItem?
        var encryption: DocumentItem?
        for item in documents {
            guard item.certificate != nil, let analysis = item.analysis else { continue }
            if analysis.kind == .signature && signature == nil { signature = item }
            if analysis.kind == .encryption && encryption == nil { encryption = item }
        }
        if let signature = signature, let encryption = encryption {
            let sameSubject = signature.certificate?.subject.encodedString == encryption.certificate?.subject.encodedString
            return sameSubject ? (signature, encryption) : (signature, encryption)
        }
        return (signature, encryption)
    }
}
