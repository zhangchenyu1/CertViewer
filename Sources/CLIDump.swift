import Foundation

/// 命令行输出（`CertViewer --dump 文件...`），用于批量核对与自动化验证
enum CLIDump {
    static func run(arguments: [String]) -> Int32 {
        guard !arguments.isEmpty else {
            print("用法: CertViewer --dump <证书文件>...")
            return 2
        }
        var exitCode: Int32 = 0
        for path in arguments {
            let url = URL(fileURLWithPath: path)
            do {
                let documents = try DocumentLoader.loadFile(url: url)
                for document in documents {
                    if let cert = document.certificate {
                        printCertificate(cert, name: document.displayName)
                    } else if let crl = document.crl {
                        printCRL(crl, name: document.displayName)
                    }
                }
            } catch {
                print("✗ \(path): \(error.localizedDescription)")
                exitCode = 1
            }
        }
        return exitCode
    }

    private static func printCertificate(_ cert: X509Certificate, name: String) {
        let analysis = ComplianceAnalyzer.analyze(cert)
        print("=== \(name) ===")
        print("[类型判定] \(analysis.kind.title)")
        print("[版本] \(cert.versionName)")
        print("[序列号] 0x\(cert.serialHex)  /  \(cert.serialDecimal)")
        print("[签名算法] \(cert.signatureAlgorithm.name)  \(cert.signatureAlgorithm.oid)  参数: \(cert.signatureAlgorithm.parameterText)")
        print("[颁发者-编码顺序] \(cert.issuer.encodedString)")
        print("[颁发者-0034顺序] \(cert.issuer.gmOrderedString)")
        print("[主体-编码顺序] \(cert.subject.encodedString)")
        print("[主体-0034顺序] \(cert.subject.gmOrderedString)")
        print("[有效期] notBefore \(cert.notBefore.typeName) \(cert.notBefore.original) -> \(cert.notBefore.display)")
        print("         notAfter  \(cert.notAfter.typeName) \(cert.notAfter.original) -> \(cert.notAfter.display)")
        print("[公钥] \(cert.spki.summary)")
        print("        算法 OID: \(cert.spki.algorithmOID)  曲线 OID: \(cert.spki.curveOID ?? "无")  参数为 NULL: \(cert.spki.parametersIsNull)")
        print("        公钥字节(\(cert.spki.keyBytes.count)): \(ASN1Node.hex(Array(cert.spki.keyBytes.prefix(12))))…")
        print("[签名值] \(cert.signatureBytes.count) 字节: \(ASN1Node.hex(Array(cert.signatureBytes.prefix(12))))…")
        print("[SHA-256] \(cert.fingerprintSHA256)")
        print("[SHA-1]   \(cert.fingerprintSHA1)")
        print("[自签名（结构判定）] \(cert.isSelfSignedStructural ? "是" : "否")")
        print("[扩展] 共 \(cert.extensions.count) 项")
        for ext in cert.extensions {
            print("  - \(ext.name) \(ext.oid) critical=\(ext.critical)")
            for field in ext.fields {
                print("      \(field.label): \(field.value)")
            }
        }
        print("[合规检查] \(analysis.overallText)（符合 \(analysis.passCount) / 不符合 \(analysis.failCount) / 需确认 \(analysis.warnCount)）")
        for check in analysis.checks {
            print("  [\(check.level.rawValue)] \(check.title)")
            print("      \(check.detail)")
            print("      依据：\(check.reference)")
        }
        print("")
    }

    private static func printCRL(_ crl: X509CRL, name: String) {
        print("=== \(name) ===")
        print("[类型] 证书撤销列表（CRL）")
        print("[版本] \(crl.versionName)")
        print("[签名算法] \(crl.signatureAlgorithm.name)  \(crl.signatureAlgorithm.oid)")
        print("[颁发者-编码顺序] \(crl.issuer.encodedString)")
        print("[颁发者-0034顺序] \(crl.issuer.gmOrderedString)")
        print("[thisUpdate] \(crl.thisUpdate.typeName) \(crl.thisUpdate.original) -> \(crl.thisUpdate.display)")
        if let nextUpdate = crl.nextUpdate {
            print("[nextUpdate] \(nextUpdate.typeName) \(nextUpdate.original) -> \(nextUpdate.display)")
        } else {
            print("[nextUpdate] 缺省")
        }
        print("[CRL Number] \(crl.crlNumber ?? "无")")
        print("[撤销条目] 共 \(crl.revokedEntries.count) 条")
        for entry in crl.revokedEntries {
            print("  - 序列号 0x\(entry.serialHex) / \(entry.serialDecimal)  时间 \(entry.revocationDate.display)  原因 \(entry.reasonText ?? "未指定")")
        }
        print("[CRL 扩展] 共 \(crl.extensions.count) 项")
        for ext in crl.extensions {
            print("  - \(ext.name) \(ext.oid) critical=\(ext.critical)")
            for field in ext.fields {
                print("      \(field.label): \(field.value)")
            }
        }
        print("[签名值] \(crl.signatureBytes.count) 字节")
        print("")
    }
}
