import Foundation

/// 检查结论等级
enum CheckLevel: String {
    case pass = "符合"
    case fail = "不符合"
    case warn = "需确认"
    case notApplicable = "不适用"

    var symbol: String {
        switch self {
        case .pass: return "checkmark.circle.fill"
        case .fail: return "xmark.octagon.fill"
        case .warn: return "exclamationmark.triangle.fill"
        case .notApplicable: return "minus.circle"
        }
    }
}

/// 一条合规检查结果
struct ComplianceCheck {
    let level: CheckLevel
    let title: String
    let detail: String
    let reference: String
}

/// 证书角色判定
enum CertificateKind {
    case ca
    case signature
    case encryption
    case dualUse
    case undetermined

    var title: String {
        switch self {
        case .ca: return "CA 证书"
        case .signature: return "终端实体签名证书"
        case .encryption: return "终端实体加密证书"
        case .dualUse: return "双用途证书"
        case .undetermined: return "终端实体证书（用途未标明）"
        }
    }
}

/// 分析结果
struct CertificateAnalysis {
    let kind: CertificateKind
    let checks: [ComplianceCheck]

    var passCount: Int { checks.filter { $0.level == .pass }.count }
    var failCount: Int { checks.filter { $0.level == .fail }.count }
    var warnCount: Int { checks.filter { $0.level == .warn }.count }

    var overallLevel: CheckLevel {
        if failCount > 0 { return .fail }
        if warnCount > 0 { return .warn }
        return .pass
    }

    var overallText: String {
        switch overallLevel {
        case .pass: return "符合国密证书格式要求"
        case .fail: return "存在 \(failCount) 项不符合"
        case .warn: return "存在 \(warnCount) 项需人工确认"
        case .notApplicable: return "无检查项"
        }
    }
}

/// 按 GM/T 0015-2012（证书/CRL 格式）与 GM/T 0034-2014（系统与运行要求）做的规则检查。
/// 只做结构与字段层面的核对，不验证签名有效性。
enum ComplianceAnalyzer {
    static func analyze(_ cert: X509Certificate) -> CertificateAnalysis {
        let kind = determineKind(cert)
        var checks: [ComplianceCheck] = []

        checks.append(versionCheck(cert))
        checks.append(serialCheck(cert))
        checks.append(signatureAlgorithmConsistencyCheck(cert))
        checks.append(issuerNotEmptyCheck(cert))
        checks.append(timeEncodingCheck(cert))
        checks.append(subjectAndSANCheck(cert))
        checks.append(publicKeyParametersCheck(cert))
        checks.append(signatureValueFormatCheck(cert))
        checks.append(uniqueIDCheck(cert))
        checks.append(duplicateExtensionCheck(cert))
        checks.append(keyUsageCriticalCheck(cert))
        checks.append(keyUsageCombinationCheck(cert, kind: kind))
        checks.append(basicConstraintsCheck(cert, kind: kind))
        checks.append(subjectKeyIdentifierCheck(cert, kind: kind))
        checks.append(authorityKeyIdentifierCheck(cert))
        checks.append(extensionCriticalityCheck(cert))
        checks.append(algorithmCheck(cert))
        checks.append(crlDistributionPointCheck(cert))
        checks.append(validityPeriodCheck(cert))
        checks.append(contentsOf: distinguishedNameOrderChecks(cert))
        checks.append(pairingHint(cert, kind: kind))

        return CertificateAnalysis(kind: kind, checks: checks)
    }

    // MARK: - 判定

    static func determineKindPublic(_ cert: X509Certificate) -> CertificateKind {
        determineKind(cert)
    }

    private static func determineKind(_ cert: X509Certificate) -> CertificateKind {
        if cert.isCA { return .ca }
        let bits = cert.keyUsageBits
        let signUse = bits.contains(0) || bits.contains(1)
        let encUse = bits.contains(2) || bits.contains(3) || bits.contains(4)
        switch (signUse, encUse) {
        case (true, true): return .dualUse
        case (true, false): return .signature
        case (false, true): return .encryption
        default: return .undetermined
        }
    }

    // MARK: - 结构类检查

    private static func versionCheck(_ cert: X509Certificate) -> ComplianceCheck {
        if cert.version == 2 {
            return ComplianceCheck(
                level: .pass,
                title: "证书版本为 v3",
                detail: "version = 2（编码为 X.509 v3）",
                reference: "GM/T 0015-2012 第 5 章 证书结构"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "证书版本不是 v3",
            detail: "实际为 \(cert.versionName)。国密证书与扩展域要求使用 v3。",
            reference: "GM/T 0015-2012 第 5 章 证书结构"
        )
    }

    private static func serialCheck(_ cert: X509Certificate) -> ComplianceCheck {
        guard let first = cert.serialBytes.first else {
            return ComplianceCheck(level: .fail, title: "序列号为空", detail: "serialNumber 不能为空", reference: "GM/T 0015-2012 第 5 章 证书结构")
        }
        if first & 0x80 != 0 {
            return ComplianceCheck(
                level: .fail,
                title: "序列号为负数",
                detail: "首位字节最高位为 1，会被解释为负整数；应为正整数编码。",
                reference: "GM/T 0015-2012 第 5 章 证书结构"
            )
        }
        if cert.serialBytes.count > 20 {
            return ComplianceCheck(
                level: .fail,
                title: "序列号超长",
                detail: "共 \(cert.serialBytes.count) 字节，标准要求不超过 20 字节。",
                reference: "GM/T 0015-2012 第 5 章 证书结构"
            )
        }
        return ComplianceCheck(
            level: .pass,
            title: "序列号为合法正整数",
            detail: "长度 \(cert.serialBytes.count) 字节（要求 1~20 字节），值 \(cert.serialDecimal)",
            reference: "GM/T 0015-2012 第 5 章 证书结构"
        )
    }

    private static func signatureAlgorithmConsistencyCheck(_ cert: X509Certificate) -> ComplianceCheck {
        if cert.tbsSignature.oid == cert.signatureAlgorithm.oid {
            return ComplianceCheck(
                level: .pass,
                title: "内外签名算法一致",
                detail: "tbsCertificate.signature 与 signatureAlgorithm 均为 \(cert.signatureAlgorithm.name)（\(cert.signatureAlgorithm.oid)）",
                reference: "GM/T 0015-2012 第 5 章 证书结构"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "内外签名算法不一致",
            detail: "tbs 内为 \(cert.tbsSignature.name)（\(cert.tbsSignature.oid)），外层为 \(cert.signatureAlgorithm.name)（\(cert.signatureAlgorithm.oid)），依赖方校验会失败。",
            reference: "GM/T 0015-2012 第 5 章 证书结构"
        )
    }

    private static func issuerNotEmptyCheck(_ cert: X509Certificate) -> ComplianceCheck {
        if cert.issuer.isEmpty {
            return ComplianceCheck(level: .fail, title: "颁发者 DN 为空", detail: "issuer 不能为空。", reference: "GM/T 0015-2012 第 5 章 证书结构")
        }
        return ComplianceCheck(level: .pass, title: "颁发者 DN 非空", detail: cert.issuer.encodedString, reference: "GM/T 0015-2012 第 5 章 证书结构")
    }

    private static func timeEncodingCheck(_ cert: X509Certificate) -> ComplianceCheck {
        var problems: [String] = []
        for time in [cert.notBefore, cert.notAfter] {
            let name = time.typeName
            if !time.hasZulu {
                problems.append("\(name) 未使用 Zulu 时间（应以 Z 结尾）：\(time.original)")
            }
            if !time.hasSeconds {
                problems.append("\(name) 未包含秒：\(time.original)")
            }
            if let date = time.date {
                let cutoff = DateComponents(year: 2049, month: 12, day: 31, hour: 23, minute: 59, second: 59)
                var calendar = Calendar(identifier: .gregorian)
                calendar.timeZone = TimeZone(identifier: "UTC") ?? TimeZone(secondsFromGMT: 0)!
                if let limit = calendar.date(from: cutoff), date > limit, name == "UTCTime" {
                    problems.append("时间晚于 2049-12-31，应使用 GeneralizedTime：\(time.original)")
                }
                if let limit = calendar.date(from: cutoff), date <= limit, name == "GeneralizedTime" {
                    problems.append("时间早于 2050 年，应使用 UTCTime：\(time.original)")
                }
            }
        }
        if problems.isEmpty {
            return ComplianceCheck(
                level: .pass,
                title: "有效期时间编码正确",
                detail: "notBefore 为 \(cert.notBefore.typeName)：\(cert.notBefore.original)，notAfter 为 \(cert.notAfter.typeName)：\(cert.notAfter.original)",
                reference: "GM/T 0015-2012 第 5 章 有效期"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "有效期时间编码不符合规则",
            detail: problems.joined(separator: "；") + "。规则：2049 年及以前用 UTCTime，2050 年起用 GeneralizedTime，均为 Zulu 时间且必须含秒。",
            reference: "GM/T 0015-2012 第 5 章 有效期"
        )
    }

    private static func subjectAndSANCheck(_ cert: X509Certificate) -> ComplianceCheck {
        guard cert.subject.isEmpty else {
            return ComplianceCheck(
                level: .pass,
                title: "主体 DN 非空",
                detail: cert.subject.encodedString,
                reference: "GM/T 0015-2012 第 5 章 证书结构"
            )
        }
        let sanExtension = cert.ext(oid: "2.5.29.17")
        if let sanExtension = sanExtension, sanExtension.critical, !cert.subjectAltNames.isEmpty {
            return ComplianceCheck(
                level: .pass,
                title: "主体为空且扩展名替代名称正确",
                detail: "subject 为空，已通过 subjectAltName（关键扩展）承载名称。",
                reference: "GM/T 0015-2012 第 5 章 证书结构"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "主体为空但缺少关键扩展名替代名称",
            detail: "subject 为空时，subjectAltName 必须存在且标记为关键。",
            reference: "GM/T 0015-2012 第 5 章 证书结构"
        )
    }

    private static func publicKeyParametersCheck(_ cert: X509Certificate) -> ComplianceCheck {
        let spki = cert.spki
        if spki.isSM2 {
            if spki.hasParameters && spki.curveOID != nil {
                return ComplianceCheck(
                    level: .pass,
                    title: "SM2 公钥与命名曲线参数正确",
                    detail: "算法 \(spki.algorithmName)（\(spki.algorithmOID)），参数为命名曲线 \(spki.curveName ?? "")（\(spki.curveOID ?? "")），密钥长度 \(spki.keyBitLength ?? 0) 位。",
                    reference: "GM/T 0015-2012 第 5 章 公钥算法标识"
                )
            }
            return ComplianceCheck(
                level: .fail,
                title: "SM2 公钥缺少命名曲线参数",
                detail: "SM2 公钥参数应使用命名曲线 OID，当前参数为 \(cert.spki.hasParameters ? "非 OID 形式" : "缺省")。",
                reference: "GM/T 0015-2012 第 5 章 公钥算法标识"
            )
        }
        if spki.algorithmOID == "1.2.840.113549.1.1.1" {
            if spki.parametersIsNull {
                return ComplianceCheck(
                    level: .pass,
                    title: "RSA 公钥参数为 NULL",
                    detail: "RSA 公钥 \(spki.summary)。",
                    reference: "GM/T 0015-2012 第 5 章 公钥算法标识"
                )
            }
            return ComplianceCheck(
                level: .warn,
                title: "RSA 公钥参数不是 NULL",
                detail: "RSA 的 AlgorithmIdentifier 参数按惯例为 NULL。",
                reference: "GM/T 0015-2012 第 5 章 公钥算法标识"
            )
        }
        return ComplianceCheck(
            level: .notApplicable,
            title: "公钥算法非国密算法",
            detail: "公钥算法为 \(spki.summary)。",
            reference: "GM/T 0015-2012 第 5 章 公钥算法标识"
        )
    }

    private static func signatureValueFormatCheck(_ cert: X509Certificate) -> ComplianceCheck {
        let style = OIDTable.signatureValueStyle(oid: cert.signatureAlgorithm.oid)
        switch style {
        case .ecdsaLike:
            if let inner = try? ASN1Parser.parse(cert.signatureBytes),
               inner.count == 1, inner[0].isUniversal, inner[0].tagNumber == 0x10,
               inner[0].children.count == 2,
               inner[0].children[0].tagNumber == 0x02, inner[0].children[1].tagNumber == 0x02 {
                return ComplianceCheck(
                    level: .pass,
                    title: "SM2/ECDSA 签名值格式正确",
                    detail: "signatureValue 内为 DER 编码的 SEQUENCE { r, s }，共 \(cert.signatureBytes.count) 字节。",
                    reference: "GM/T 0015-2012 第 5 章 签名值"
                )
            }
            return ComplianceCheck(
                level: .fail,
                title: "SM2/ECDSA 签名值格式异常",
                detail: "签名算法 \(cert.signatureAlgorithm.name) 的签名值应为 DER SEQUENCE{ r, s }。",
                reference: "GM/T 0015-2012 第 5 章 签名值"
            )
        case .raw:
            return ComplianceCheck(
                level: .pass,
                title: "签名值为原始字节",
                detail: "\(cert.signatureAlgorithm.name) 的签名长度为 \(cert.signatureBytes.count) 字节。",
                reference: "GM/T 0015-2012 第 5 章 签名值"
            )
        }
    }

    private static func uniqueIDCheck(_ cert: X509Certificate) -> ComplianceCheck {
        if cert.hasIssuerUID || cert.hasSubjectUID {
            return ComplianceCheck(
                level: .fail,
                title: "出现了不使用的唯一标识字段",
                detail: "issuerUniqueID / subjectUniqueID 在标准中不使用。",
                reference: "GM/T 0015-2012 第 5 章 证书结构"
            )
        }
        return ComplianceCheck(
            level: .pass,
            title: "未使用 issuerUniqueID / subjectUniqueID",
            detail: "符合标准要求。",
            reference: "GM/T 0015-2012 第 5 章 证书结构"
        )
    }

    private static func duplicateExtensionCheck(_ cert: X509Certificate) -> ComplianceCheck {
        var seen: Set<String> = []
        var duplicates: Set<String> = []
        for ext in cert.extensions {
            if seen.contains(ext.oid) {
                duplicates.insert(ext.oid)
            }
            seen.insert(ext.oid)
        }
        if duplicates.isEmpty {
            return ComplianceCheck(
                level: .pass,
                title: "扩展无重复项",
                detail: "共 \(cert.extensions.count) 个扩展。",
                reference: "GM/T 0015-2012 第 5 章 扩展域"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "扩展 OID 重复",
            detail: "重复的扩展：\(duplicates.sorted().joined(separator: "、"))。同一证书内扩展 OID 不得重复。",
            reference: "GM/T 0015-2012 第 5 章 扩展域"
        )
    }

    private static func keyUsageCriticalCheck(_ cert: X509Certificate) -> ComplianceCheck {
        guard let ext = cert.ext(oid: "2.5.29.15") else {
            return ComplianceCheck(
                level: .warn,
                title: "缺少 keyUsage 扩展",
                detail: "双证书体系中签名证书与加密证书依靠 keyUsage 区分，建议包含并标记为关键。",
                reference: "GM/T 0015-2012 附录 C"
            )
        }
        if ext.critical {
            return ComplianceCheck(
                level: .pass,
                title: "keyUsage 标记为关键",
                detail: "已设置为 critical。",
                reference: "GM/T 0015-2012 附录 C"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "keyUsage 未标记为关键",
            detail: "标准中签名证书、加密证书的 keyUsage 均为关键扩展（critical = TRUE）。",
            reference: "GM/T 0015-2012 附录 C"
        )
    }

    private static func keyUsageCombinationCheck(_ cert: X509Certificate, kind: CertificateKind) -> ComplianceCheck {
        let bits = cert.keyUsageBits
        let bitText = keyUsageText(bits)
        switch kind {
        case .ca:
            let hasCertSign = bits.contains(5)
            let hasCRLSign = bits.contains(6)
            if hasCertSign && hasCRLSign {
                return ComplianceCheck(
                    level: .pass,
                    title: "CA 证书 keyUsage 正确",
                    detail: "包含 keyCertSign 与 cRLSign：\(bitText)",
                    reference: "GM/T 0015-2012 附录 C"
                )
            }
            return ComplianceCheck(
                level: .fail,
                title: "CA 证书 keyUsage 不完整",
                detail: "CA 证书应同时包含 keyCertSign 和 cRLSign：\(bitText)",
                reference: "GM/T 0015-2012 附录 C"
            )
        case .signature:
            let expected = [0, 1]
            let unexpected = [2, 3, 4, 5, 6, 7, 8].filter { bits.contains($0) }
            if expected.allSatisfy({ bits.contains($0) }) && unexpected.isEmpty {
                return ComplianceCheck(
                    level: .pass,
                    title: "签名证书 keyUsage 与附录 C.3 一致",
                    detail: "digitalSignature=1、nonRepudiation=1，其余用途位为 0：\(bitText)",
                    reference: "GM/T 0015-2012 附录 C.3"
                )
            }
            return ComplianceCheck(
                level: .warn,
                title: "签名证书 keyUsage 与附录 C.3 存在差异",
                detail: "附录 C.3 要求仅置 digitalSignature 与 nonRepudiation：\(bitText)",
                reference: "GM/T 0015-2012 附录 C.3"
            )
        case .encryption:
            let expected = [2, 3, 4]
            let unexpected = [0, 1, 5, 6, 7, 8].filter { bits.contains($0) }
            if expected.allSatisfy({ bits.contains($0) }) && unexpected.isEmpty {
                return ComplianceCheck(
                    level: .pass,
                    title: "加密证书 keyUsage 与附录 C.4 一致",
                    detail: "keyEncipherment=1、dataEncipherment=1、keyAgreement=1，其余用途位为 0：\(bitText)",
                    reference: "GM/T 0015-2012 附录 C.4"
                )
            }
            return ComplianceCheck(
                level: .warn,
                title: "加密证书 keyUsage 与附录 C.4 存在差异",
                detail: "附录 C.4 要求仅置 keyEncipherment、dataEncipherment、keyAgreement：\(bitText)",
                reference: "GM/T 0015-2012 附录 C.4"
            )
        case .dualUse:
            return ComplianceCheck(
                level: .fail,
                title: "同一证书同时具备签名与加密用途",
                detail: "标准要求签名证书与加密证书成对出现；双用途单证书存在安全和管理问题，不建议使用：\(bitText)",
                reference: "GM/T 0015-2012 附录 C"
            )
        case .undetermined:
            return ComplianceCheck(
                level: .warn,
                title: "keyUsage 无法判定证书角色",
                detail: "未置任何签名或加密用途位：\(bitText)",
                reference: "GM/T 0015-2012 附录 C"
            )
        }
    }

    private static func keyUsageText(_ bits: Set<Int>) -> String {
        if bits.isEmpty { return "（无用途位）" }
        let names = bits.sorted().compactMap { index in
            OIDTable.keyUsageBits.first { $0.index == index }?.name
        }
        return names.joined(separator: "、")
    }

    private static func basicConstraintsCheck(_ cert: X509Certificate, kind: CertificateKind) -> ComplianceCheck {
        guard let basic = cert.basicConstraints else {
            if kind == .ca {
                return ComplianceCheck(
                    level: .fail,
                    title: "CA 证书缺少 basicConstraints",
                    detail: "CA 证书必须包含 basicConstraints 并标记为关键扩展。",
                    reference: "GM/T 0015-2012 附录 C"
                )
            }
            return ComplianceCheck(
                level: .warn,
                title: "缺少 basicConstraints 扩展",
                detail: "终端实体证书一般包含 basicConstraints（CA:FALSE，关键）。",
                reference: "GM/T 0015-2012 附录 C"
            )
        }
        var problems: [String] = []
        if !basic.critical {
            problems.append("未标记为关键")
        }
        if kind == .ca && !basic.isCA {
            problems.append("CA 证书的 cA 应为 TRUE")
        }
        if kind != .ca && basic.isCA {
            problems.append("终端实体证书的 cA 不应为 TRUE")
        }
        if !problems.isEmpty {
            return ComplianceCheck(
                level: .fail,
                title: "basicConstraints 不符合要求",
                detail: problems.joined(separator: "；") + "。",
                reference: "GM/T 0015-2012 附录 C"
            )
        }
        var detail = "cA = \(basic.isCA ? "TRUE" : "FALSE")"
        if let pathLen = basic.pathLen {
            detail += "，pathLenConstraint = \(pathLen)"
        }
        detail += "，关键扩展"
        return ComplianceCheck(
            level: .pass,
            title: "basicConstraints 正确",
            detail: detail,
            reference: "GM/T 0015-2012 附录 C"
        )
    }

    private static func subjectKeyIdentifierCheck(_ cert: X509Certificate, kind: CertificateKind) -> ComplianceCheck {
        if cert.subjectKeyIdentifier != nil {
            return ComplianceCheck(
                level: .pass,
                title: "包含 subjectKeyIdentifier",
                detail: ASN1Node.hex(cert.subjectKeyIdentifier ?? []),
                reference: "GM/T 0015-2012 第 5 章 扩展域"
            )
        }
        if kind == .ca {
            return ComplianceCheck(
                level: .fail,
                title: "CA 证书缺少 subjectKeyIdentifier",
                detail: "标准要求 CA 证书必须包含该扩展。",
                reference: "GM/T 0015-2012 第 5 章 扩展域"
            )
        }
        return ComplianceCheck(
            level: .warn,
            title: "缺少 subjectKeyIdentifier",
            detail: "终端实体证书建议包含，便于构建证书链。",
            reference: "GM/T 0015-2012 第 5 章 扩展域"
        )
    }

    private static func authorityKeyIdentifierCheck(_ cert: X509Certificate) -> ComplianceCheck {
        if cert.authorityKeyIdentifier != nil {
            return ComplianceCheck(
                level: .pass,
                title: "包含 authorityKeyIdentifier",
                detail: ASN1Node.hex(cert.authorityKeyIdentifier ?? []),
                reference: "GM/T 0015-2012 第 5 章 扩展域"
            )
        }
        if cert.isSelfSignedStructural {
            return ComplianceCheck(
                level: .notApplicable,
                title: "自签名证书可省略 authorityKeyIdentifier",
                detail: "标准要求除自签名证书外都应包含。",
                reference: "GM/T 0015-2012 第 5 章 扩展域"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "缺少 authorityKeyIdentifier",
            detail: "非自签名证书应包含该扩展，否则依赖方难以定位签发者公钥。",
            reference: "GM/T 0015-2012 第 5 章 扩展域"
        )
    }

    private static func extensionCriticalityCheck(_ cert: X509Certificate) -> ComplianceCheck {
        // 标准中将 AKI/SKI、CDP、AIA、SAN 等列为非关键扩展
        let shouldBeNonCritical = ["2.5.29.14", "2.5.29.35", "2.5.29.31", "1.3.6.1.5.5.7.1.1", "2.5.29.32"]
        let wronglyCritical = cert.extensions.filter { shouldBeNonCritical.contains($0.oid) && $0.critical }
        if wronglyCritical.isEmpty {
            return ComplianceCheck(
                level: .pass,
                title: "非关键扩展标记正确",
                detail: "subjectKeyIdentifier、authorityKeyIdentifier、CRLDistributionPoints、AIA、certificatePolicies 均未标记为关键。",
                reference: "GM/T 0015-2012 第 5 章 扩展域"
            )
        }
        return ComplianceCheck(
            level: .warn,
            title: "部分扩展被标记为关键",
            detail: wronglyCritical.map { "\($0.name)（\($0.oid)）" }.joined(separator: "、") + " 在标准中为非关键扩展，标记为关键可能导致部分依赖方拒绝证书。",
            reference: "GM/T 0015-2012 第 5 章 扩展域"
        )
    }

    private static func algorithmCheck(_ cert: X509Certificate) -> ComplianceCheck {
        let sig = cert.signatureAlgorithm
        let isGM = sig.oid == "1.2.156.10197.1.501" || sig.oid == "1.2.156.10197.1.504" || cert.spki.isSM2
        if isGM {
            return ComplianceCheck(
                level: .pass,
                title: "使用国密算法",
                detail: "签名算法 \(sig.name)，公钥 \(cert.spki.summary)。",
                reference: "GM/T 0034-2014 第 5 章 / 第 8 章"
            )
        }
        return ComplianceCheck(
            level: .warn,
            title: "未使用 SM2 签名算法",
            detail: "签名算法为 \(sig.name)。GM/T 0034-2014 要求证书认证系统采用 SM2 等国家密码主管部门批准的算法，RSA 多见于兼容或过渡场景。",
            reference: "GM/T 0034-2014 第 5 章 / 第 8 章"
        )
    }

    private static func crlDistributionPointCheck(_ cert: X509Certificate) -> ComplianceCheck {
        let uris = cert.crlDistributionURIs
        guard !uris.isEmpty else {
            if cert.isCA {
                return ComplianceCheck(
                    level: .notApplicable,
                    title: "未配置 CRL 分发点",
                    detail: "CA 证书通常不配置 CRL 分发点。",
                    reference: "GM/T 0034-2014 第 5.5 条"
                )
            }
            return ComplianceCheck(
                level: .warn,
                title: "未配置 CRL 分发点",
                detail: "终端实体证书建议包含 CRLDistributionPoints，便于依赖方查询吊销状态。",
                reference: "GM/T 0034-2014 第 5.5 条"
            )
        }
        let invalid = uris.filter { uri in
            guard let url = URL(string: uri), let scheme = url.scheme?.lowercased() else { return true }
            return !["http", "https", "ldap", "ldaps", "ftp"].contains(scheme) || url.host == nil
        }
        if invalid.isEmpty {
            return ComplianceCheck(
                level: .pass,
                title: "CRL 分发点地址有效",
                detail: uris.joined(separator: "、"),
                reference: "GM/T 0034-2014 第 5.5 条"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "CRL 分发点地址无效",
            detail: invalid.joined(separator: "、") + " 不是可访问的有效地址。",
            reference: "GM/T 0034-2014 第 5.5 条"
        )
    }

    private static func validityPeriodCheck(_ cert: X509Certificate) -> ComplianceCheck {
        guard let notBefore = cert.notBefore.date, let notAfter = cert.notAfter.date else {
            return ComplianceCheck(
                level: .warn,
                title: "有效期无法解析",
                detail: "notBefore / notAfter 存在非法时间值。",
                reference: "GM/T 0015-2012 第 5 章 有效期"
            )
        }
        let now = Date()
        if now < notBefore {
            return ComplianceCheck(
                level: .warn,
                title: "证书尚未生效",
                detail: "当前时间早于 notBefore（\(cert.notBefore.display)）。",
                reference: "GM/T 0015-2012 第 5 章 有效期"
            )
        }
        if now > notAfter {
            return ComplianceCheck(
                level: .fail,
                title: "证书已过期",
                detail: "notAfter 为 \(cert.notAfter.display)，已超出有效期。",
                reference: "GM/T 0015-2012 第 5 章 有效期"
            )
        }
        return ComplianceCheck(
            level: .pass,
            title: "证书在有效期内",
            detail: "\(cert.notBefore.display) ~ \(cert.notAfter.display)",
            reference: "GM/T 0015-2012 第 5 章 有效期"
        )
    }

    // MARK: - GM/T 0034 第 5.4 条 DN 顺序

    private static func distinguishedNameOrderChecks(_ cert: X509Certificate) -> [ComplianceCheck] {
        [dnCheck(cert: cert, name: "主体", dn: cert.subject), dnCheck(cert: cert, name: "颁发者", dn: cert.issuer)]
    }

    private static func dnCheck(cert: X509Certificate, name: String, dn: DistinguishedName) -> ComplianceCheck {
        let attributes = dn.attributes
        var problems: [String] = []
        var notes: [String] = []

        let cnIndex = attributes.firstIndex { $0.oid == "2.5.4.3" }
        if let cnIndex = cnIndex {
            if cnIndex != 0 {
                problems.append("CN 未放在最前面（实际第 \(cnIndex + 1) 位）")
            }
        } else {
            notes.append("无 CN 项")
        }

        let cIndex = attributes.firstIndex { $0.oid == "2.5.4.6" }
        if let cIndex = cIndex {
            if cIndex != attributes.count - 1 {
                problems.append("C 未放在最后（实际第 \(cIndex + 1) 位，共 \(attributes.count) 项）")
            }
            if attributes[cIndex].value.uppercased() != "CN" {
                problems.append("C 的值不是 CN（实际 \(attributes[cIndex].value)）")
            }
        }

        let ouIndex = attributes.firstIndex { $0.oid == "2.5.4.11" }
        let oIndex = attributes.firstIndex { $0.oid == "2.5.4.10" }
        if let ouIndex = ouIndex, let oIndex = oIndex, ouIndex > oIndex {
            problems.append("OU 在 O 之后（要求 OU 在 O 前面）")
        }

        let lIndex = attributes.firstIndex { $0.oid == "2.5.4.7" }
        let sIndex = attributes.firstIndex { $0.oid == "2.5.4.8" }
        if let lIndex = lIndex, let sIndex = sIndex, lIndex > sIndex {
            problems.append("L 在 S 之后（要求 L 在 S 前面）")
        }

        let dnText = "编码顺序：\(dn.encodedString)"
        if problems.isEmpty {
            return ComplianceCheck(
                level: .pass,
                title: "\(name) DN 排列符合要求",
                detail: dnText + "；0034 建议顺序：" + dn.gmOrderedString,
                reference: "GM/T 0034-2014 第 5.4 条"
            )
        }
        let noteText = notes.isEmpty ? "" : "（" + notes.joined(separator: "；") + "）"
        // 0034 的 DN 排列要求针对国密证书；非 SM2 证书（如境外 CA 的 RSA 根）只作提示
        let isGMCertificate = cert.spki.isSM2 || cert.signatureAlgorithm.oid.hasPrefix("1.2.156.")
        if !isGMCertificate {
            return ComplianceCheck(
                level: .warn,
                title: "\(name) DN 排列与 0034 要求不同（非国密证书）",
                detail: problems.joined(separator: "；") + noteText + "。该证书不是 SM2 国密证书，此项按 0034 第 5.4 条仅作参考。" + dnText,
                reference: "GM/T 0034-2014 第 5.4 条"
            )
        }
        return ComplianceCheck(
            level: .fail,
            title: "\(name) DN 排列不符合要求",
            detail: problems.joined(separator: "；") + noteText + "。" + dnText + "；0034 建议顺序：" + dn.gmOrderedString,
            reference: "GM/T 0034-2014 第 5.4 条"
        )
    }

    // MARK: - 双证书提示

    private static func pairingHint(_ cert: X509Certificate, kind: CertificateKind) -> ComplianceCheck {
        switch kind {
        case .signature:
            return ComplianceCheck(
                level: .warn,
                title: "签名证书需与加密证书成对核对",
                detail: "标准要求签名证书与加密证书成对出现。可在「双证书比对」页加载同一主体的另一张证书进行核对。",
                reference: "GM/T 0015-2012 附录 C / GM/T 0034-2014 第 5 章"
            )
        case .encryption:
            return ComplianceCheck(
                level: .warn,
                title: "加密证书需与签名证书成对核对",
                detail: "加密证书的密钥对由 KMC 生成并托管。可在「双证书比对」页加载同一主体的签名证书进行核对。",
                reference: "GM/T 0015-2012 附录 C / GM/T 0034-2014 第 9 章"
            )
        default:
            return ComplianceCheck(
                level: .notApplicable,
                title: "成对性检查不适用于当前证书",
                detail: "该证书不是终端实体签名/加密证书，无需成对核对。",
                reference: "GM/T 0015-2012 附录 C"
            )
        }
    }
}

// MARK: - 双证书比对

/// 签名证书与加密证书的成对核对
enum PairAnalyzer {
    struct PairResult {
        let checks: [ComplianceCheck]
        let keyUsageRows: [(name: String, signature: Bool, encryption: Bool)]
    }

    static func compare(signatureCert: X509Certificate, encryptionCert: X509Certificate) -> PairResult {
        var checks: [ComplianceCheck] = []

        if signatureCert.subject.encodedString == encryptionCert.subject.encodedString {
            checks.append(ComplianceCheck(
                level: .pass,
                title: "主体 DN 一致",
                detail: signatureCert.subject.gmOrderedString,
                reference: "GM/T 0015-2012 附录 C"
            ))
        } else {
            checks.append(ComplianceCheck(
                level: .fail,
                title: "主体 DN 不一致",
                detail: "签名证书：\(signatureCert.subject.encodedString)；加密证书：\(encryptionCert.subject.encodedString)",
                reference: "GM/T 0015-2012 附录 C"
            ))
        }

        if signatureCert.issuer.encodedString == encryptionCert.issuer.encodedString {
            checks.append(ComplianceCheck(
                level: .pass,
                title: "颁发者一致",
                detail: signatureCert.issuer.encodedString,
                reference: "GM/T 0015-2012 附录 C"
            ))
        } else {
            checks.append(ComplianceCheck(
                level: .warn,
                title: "颁发者不同",
                detail: "两张证书可能来自不同 CA，通常不应出现。",
                reference: "GM/T 0015-2012 附录 C"
            ))
        }

        if signatureCert.spki.keyBytes != encryptionCert.spki.keyBytes {
            checks.append(ComplianceCheck(
                level: .pass,
                title: "两把公钥不同",
                detail: "签名密钥对与加密密钥对相互独立，符合双密钥体系要求。",
                reference: "GM/T 0034-2014 第 9 章"
            ))
        } else {
            checks.append(ComplianceCheck(
                level: .fail,
                title: "两张证书使用同一把公钥",
                detail: "签名证书与加密证书必须是两对独立密钥。",
                reference: "GM/T 0034-2014 第 9 章"
            ))
        }

        let sigKind = ComplianceAnalyzer.determineKindPublic(signatureCert)
        let encKind = ComplianceAnalyzer.determineKindPublic(encryptionCert)
        if sigKind == .signature && encKind == .encryption {
            checks.append(ComplianceCheck(
                level: .pass,
                title: "用途与角色匹配",
                detail: "一张为签名证书、一张为加密证书。",
                reference: "GM/T 0015-2012 附录 C"
            ))
        } else {
            checks.append(ComplianceCheck(
                level: .warn,
                title: "用途与角色不完全匹配",
                detail: "签名证书判定为「\(sigKind.title)」，加密证书判定为「\(encKind.title)」。",
                reference: "GM/T 0015-2012 附录 C"
            ))
        }

        let rows: [(String, Bool, Bool)] = OIDTable.keyUsageBits.map { bit in
            (bit.name, signatureCert.keyUsageBits.contains(bit.index), encryptionCert.keyUsageBits.contains(bit.index))
        }

        return PairResult(checks: checks, keyUsageRows: rows)
    }
}
