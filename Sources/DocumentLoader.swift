import Foundation

/// 文档类型
enum DocumentKind {
    case certificate
    case crl

    var title: String {
        switch self {
        case .certificate: return "证书"
        case .crl: return "CRL"
        }
    }
}

/// 一个已解析的文档
struct LoadedDocument {
    let kind: DocumentKind
    let certificate: X509Certificate?
    let crl: X509CRL?
    let der: [UInt8]
    let displayName: String
}

struct PEMBlock {
    let label: String
    let der: [UInt8]
}

enum PEMScanner {
    static func scan(_ text: String) -> [PEMBlock] {
        var blocks: [PEMBlock] = []
        var currentLabel: String?
        var base64 = ""
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("-----BEGIN ") && line.hasSuffix("-----") {
                var label = line
                label = String(label.dropFirst("-----BEGIN ".count))
                label = String(label.dropLast("-----".count))
                currentLabel = label.trimmingCharacters(in: .whitespaces)
                base64 = ""
            } else if line.hasPrefix("-----END ") {
                if let label = currentLabel,
                   let data = Data(base64Encoded: base64, options: .ignoreUnknownCharacters) {
                    blocks.append(PEMBlock(label: label, der: [UInt8](data)))
                }
                currentLabel = nil
                base64 = ""
            } else if currentLabel != nil {
                base64 += line
            }
        }
        return blocks
    }
}

enum DocumentLoader {
    static func loadFile(url: URL) throws -> [LoadedDocument] {
        let data = try Data(contentsOf: url)
        return try load(data: data, fileName: url.lastPathComponent)
    }

    static func load(data: Data, fileName: String) throws -> [LoadedDocument] {
        guard !data.isEmpty else { throw CertError.empty }
        if let text = String(data: data, encoding: .utf8), text.contains("-----BEGIN ") {
            return try loadPEM(text: text, fileName: fileName)
        }
        return try classify(der: [UInt8](data), prefix: fileName)
    }

    static func loadPEM(text: String, fileName: String) throws -> [LoadedDocument] {
        let blocks = PEMScanner.scan(text)
        guard !blocks.isEmpty else {
            throw CertError.malformed("未找到 PEM 编码块")
        }
        var documents: [LoadedDocument] = []
        for (index, block) in blocks.enumerated() {
            let name = blocks.count > 1 ? "\(fileName) [\(index + 1)]" : fileName
            switch block.label.uppercased() {
            case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
                documents += try classify(der: block.der, prefix: name)
            case "X509 CRL", "CRL":
                documents += try classify(der: block.der, prefix: name)
            case "PKCS7", "CMS":
                documents += try expandPKCS7(block.der, prefix: name)
            default:
                break
            }
        }
        guard !documents.isEmpty else {
            throw CertError.malformed("PEM 块中没有可识别的证书或 CRL")
        }
        return documents
    }

    static func classify(der: [UInt8], prefix: String) throws -> [LoadedDocument] {
        if isContentInfo(der) {
            return try expandPKCS7(der, prefix: prefix)
        }
        if let certificate = try? X509Certificate.parse(der: der) {
            return [LoadedDocument(kind: .certificate, certificate: certificate, crl: nil, der: der, displayName: prefix)]
        }
        if let crl = try? X509CRL.parse(der: der) {
            return [LoadedDocument(kind: .crl, certificate: nil, crl: crl, der: der, displayName: prefix)]
        }
        throw CertError.malformed("既不是证书、CRL，也不是 PKCS#7 容器")
    }

    private static func isContentInfo(_ der: [UInt8]) -> Bool {
        guard let roots = try? ASN1Parser.parse(der), let root = roots.first,
              root.isUniversal, root.tagNumber == 0x10, root.children.count >= 1 else {
            return false
        }
        return root.children[0].oidValue != nil
    }

    private static func expandPKCS7(_ der: [UInt8], prefix: String) throws -> [LoadedDocument] {
        guard let root = try ASN1Parser.parse(der).first,
              root.isUniversal, root.tagNumber == 0x10, root.children.count >= 2 else {
            throw CertError.notPKCS7
        }
        let contentType = root.children[0].oidValue ?? ""
        guard contentType == "1.2.840.113549.1.7.2" else {
            let name = OIDTable.pkcs7[contentType] ?? contentType
            throw CertError.malformed("PKCS#7 内容类型为 \(name)，仅支持 signedData（证书包）")
        }
        guard let signedData = root.children[1].child(0), signedData.children.count >= 3 else {
            throw CertError.notPKCS7
        }

        var certificateDERs: [[UInt8]] = []
        var crlDERs: [[UInt8]] = []
        for child in signedData.children {
            if child.isContextSpecific && child.tagNumber == 0 {
                for node in child.children {
                    certificateDERs.append(slice(der, node))
                }
            } else if child.isContextSpecific && child.tagNumber == 1 {
                for node in child.children {
                    crlDERs.append(slice(der, node))
                }
            }
        }

        var documents: [LoadedDocument] = []
        var serial = 0
        for certDER in certificateDERs {
            serial += 1
            if let certificate = try? X509Certificate.parse(der: certDER) {
                documents.append(LoadedDocument(
                    kind: .certificate,
                    certificate: certificate,
                    crl: nil,
                    der: certDER,
                    displayName: "\(prefix) · 证书 \(serial)"
                ))
            }
        }
        serial = 0
        for crlDER in crlDERs {
            serial += 1
            if let crl = try? X509CRL.parse(der: crlDER) {
                documents.append(LoadedDocument(
                    kind: .crl,
                    certificate: nil,
                    crl: crl,
                    der: crlDER,
                    displayName: "\(prefix) · CRL \(serial)"
                ))
            }
        }
        guard !documents.isEmpty else {
            throw CertError.malformed("PKCS#7 容器中没有可解析的证书或 CRL")
        }
        return documents
    }

    private static func slice(_ der: [UInt8], _ node: ASN1Node) -> [UInt8] {
        let start = min(node.startOffset, der.count)
        let end = min(node.startOffset + node.totalLength, der.count)
        guard start < end else { return [] }
        return Array(der[start..<end])
    }
}
