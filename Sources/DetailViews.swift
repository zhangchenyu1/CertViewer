import SwiftUI

enum DetailTab: String, CaseIterable, Hashable {
    case overview
    case structure
    case extensions
    case compliance
    case names
    case asn1
    case hex
    case revoked
    case compare

    var title: String {
        switch self {
        case .overview: return "概览"
        case .structure: return "结构字段"
        case .extensions: return "扩展"
        case .compliance: return "合规检查"
        case .names: return "名称（DN）"
        case .asn1: return "ASN.1 树"
        case .hex: return "十六进制"
        case .revoked: return "撤销条目"
        case .compare: return "双证书比对"
        }
    }

    static func tabs(for kind: DocumentKind) -> [DetailTab] {
        switch kind {
        case .certificate:
            return [.overview, .structure, .extensions, .compliance, .names, .asn1, .hex, .compare]
        case .crl:
            return [.overview, .structure, .revoked, .extensions, .asn1, .hex]
        }
    }
}

struct DetailView: View {
    let item: DocumentItem
    @EnvironmentObject private var state: AppState
    @State private var tab: DetailTab = .overview

    private var availableTabs: [DetailTab] { DetailTab.tabs(for: item.kind) }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            tabBar
            Divider()
            ScrollView {
                content
                    .padding(16)
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .onChange(of: item.id) { _ in
            tab = .overview
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image(systemName: item.iconName)
                .font(.system(size: 22, weight: .light))
                .foregroundStyle(Color.accentColor)
            VStack(alignment: .leading, spacing: 3) {
                Text(item.title)
                    .font(.system(size: 15, weight: .semibold))
                    .lineLimit(1)
                Text(item.fileName)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            headerBadges
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
    }

    @ViewBuilder private var headerBadges: some View {
        HStack(spacing: 6) {
            if let cert = item.certificate {
                if cert.spki.isSM2 {
                    Badge(text: "SM2", color: .blue, icon: "lock.shield")
                } else {
                    Badge(text: cert.spki.algorithmName, color: .secondary, icon: "lock")
                }
                if cert.signatureAlgorithm.oid == "1.2.156.10197.1.501" {
                    Badge(text: "SM3withSM2", color: .blue)
                }
            }
            if let analysis = item.analysis {
                Badge(
                    text: analysis.overallText,
                    color: levelColor(analysis.overallLevel),
                    icon: analysis.overallLevel.symbol
                )
            }
            Button {
                state.remove(id: item.id)
            } label: {
                Image(systemName: "xmark.circle")
                    .font(.system(size: 13))
            }
            .buttonStyle(.borderless)
            .help("从列表移除")
        }
    }

    private func levelColor(_ level: CheckLevel) -> Color {
        switch level {
        case .pass: return .green
        case .fail: return .red
        case .warn: return .orange
        case .notApplicable: return .gray
        }
    }

    private var tabBar: some View {
        HStack(spacing: 2) {
            ForEach(Array(availableTabs.enumerated()), id: \.element) { index, candidate in
                Button {
                    tab = candidate
                } label: {
                    Text(candidate.title)
                        .font(.system(size: 12, weight: tab == candidate ? .semibold : .regular))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(
                            RoundedRectangle(cornerRadius: 6)
                                .fill(tab == candidate ? Color.accentColor.opacity(0.14) : Color.clear)
                        )
                        .foregroundStyle(tab == candidate ? Color.accentColor : Color.primary)
                }
                .buttonStyle(.plain)
                .keyboardShortcut(KeyEquivalent(Character(String(index + 1))), modifiers: .command)
                .help("\(candidate.title)（⌘\(index + 1)）")
            }
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
    }

    @ViewBuilder private var content: some View {
        switch tab {
        case .overview:
            if let cert = item.certificate, let analysis = item.analysis {
                CertificateOverviewView(cert: cert, analysis: analysis)
            } else if let crl = item.crl {
                CRLOverviewView(crl: crl)
            }
        case .structure:
            if let cert = item.certificate {
                CertificateStructureView(cert: cert)
            } else if let crl = item.crl {
                CRLStructureView(crl: crl)
            }
        case .extensions:
            ExtensionsView(extensions: item.certificate?.extensions ?? item.crl?.extensions ?? [])
        case .compliance:
            if let analysis = item.analysis {
                ComplianceView(analysis: analysis)
            }
        case .names:
            if let cert = item.certificate {
                NamesView(cert: cert)
            }
        case .asn1:
            ASN1View(der: item.document.der)
        case .hex:
            HexView(der: item.document.der)
        case .revoked:
            if let crl = item.crl {
                RevokedListView(crl: crl)
            }
        case .compare:
            CompareView(anchor: item)
        }
    }
}

// MARK: - 证书概览

struct CertificateOverviewView: View {
    let cert: X509Certificate
    let analysis: CertificateAnalysis

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            summaryCard
            HStack(alignment: .top, spacing: 13) {
                subjectCard
                issuerCard
            }
            validityCard
            HStack(alignment: .top, spacing: 13) {
                publicKeyCard
                signatureCard
            }
            extensionsCard
        }
    }

    private var summaryCard: some View {
        Card("证书摘要") {
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 8) {
                    Badge(text: analysis.kind.title, color: .indigo, icon: "person.text.rectangle")
                    if cert.isSelfSignedStructural {
                        Badge(text: "自签名", color: .secondary)
                    }
                    Spacer()
                }
                InfoRow(label: "版本", value: cert.versionName)
                InfoRow(label: "序列号", value: "0x\(cert.serialHex)（\(cert.serialDecimal)）", mono: true)
                InfoRow(label: "签名算法", value: "\(cert.signatureAlgorithm.name)（\(cert.signatureAlgorithm.oid)）")
                InfoRow(label: "公钥算法", value: cert.spki.summary)
                InfoRow(label: "SHA-256", value: cert.fingerprintSHA256, mono: true)
                InfoRow(label: "SHA-1", value: cert.fingerprintSHA1, mono: true)
            }
        }
    }

    private var subjectCard: some View {
        Card("主体（Subject）") {
            VStack(alignment: .leading, spacing: 7) {
                InfoRow(label: "0034 顺序", value: cert.subject.isEmpty ? "（空）" : cert.subject.gmOrderedString)
                InfoRow(label: "编码顺序", value: cert.subject.isEmpty ? "（空）" : cert.subject.encodedString)
                if !cert.subjectAltNames.isEmpty {
                    ForEach(cert.subjectAltNames.indices, id: \.self) { index in
                        InfoRow(label: "扩展名", value: "\(cert.subjectAltNames[index].typeName)：\(cert.subjectAltNames[index].value)")
                    }
                }
            }
        }
    }

    private var issuerCard: some View {
        Card("颁发者（Issuer）") {
            VStack(alignment: .leading, spacing: 7) {
                InfoRow(label: "0034 顺序", value: cert.issuer.gmOrderedString)
                InfoRow(label: "编码顺序", value: cert.issuer.encodedString)
                if let ski = cert.subjectKeyIdentifier {
                    InfoRow(label: "SKI", value: ASN1Node.hex(ski), mono: true)
                }
                if let aki = cert.authorityKeyIdentifier {
                    InfoRow(label: "AKI", value: ASN1Node.hex(aki), mono: true)
                }
            }
        }
    }

    private var validityCard: some View {
        Card("有效期") {
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 8) {
                    validityBadge
                    Spacer()
                }
                InfoRow(
                    label: "notBefore",
                    value: "\(cert.notBefore.typeName) \(cert.notBefore.original)  →  \(cert.notBefore.display)",
                    mono: true
                )
                InfoRow(
                    label: "notAfter",
                    value: "\(cert.notAfter.typeName) \(cert.notAfter.original)  →  \(cert.notAfter.display)",
                    mono: true
                )
            }
        }
    }

    private var validityBadge: some View {
        let now = Date()
        if let notBefore = cert.notBefore.date, now < notBefore {
            return Badge(text: "尚未生效", color: .orange, icon: "clock.badge.exclamationmark")
        }
        if let notAfter = cert.notAfter.date, now > notAfter {
            return Badge(text: "已过期", color: .red, icon: "xmark.octagon")
        }
        if let days = cert.notAfter.remainingDays {
            return Badge(text: "有效，剩余 \(days) 天", color: .green, icon: "checkmark.circle")
        }
        return Badge(text: "有效期无法解析", color: .gray)
    }

    private var publicKeyCard: some View {
        Card("公钥") {
            VStack(alignment: .leading, spacing: 7) {
                InfoRow(label: "算法", value: cert.spki.summary)
                InfoRow(label: "算法 OID", value: cert.spki.algorithmOID, mono: true)
                if let curveOID = cert.spki.curveOID {
                    InfoRow(label: "曲线", value: "\(cert.spki.curveName ?? "")（\(curveOID)）")
                }
                InfoRow(label: "参数", value: cert.spki.hasParameters ? (cert.spki.curveOID != nil ? "命名曲线 OID" : "非 OID 参数") : "缺省")
                if let modulus = cert.spki.rsaModulus {
                    InfoRow(label: "模数位数", value: "\(SubjectPublicKeyInfo.bitCount(modulus)) 位")
                }
                if let exponent = cert.spki.rsaExponent {
                    InfoRow(label: "公钥指数", value: "\(exponent)")
                }
                MonoBlock(text: ASN1Node.hex(cert.spki.keyBytes))
            }
        }
    }

    private var signatureCard: some View {
        Card("签名") {
            VStack(alignment: .leading, spacing: 7) {
                InfoRow(label: "算法", value: "\(cert.signatureAlgorithm.name)")
                InfoRow(label: "参数", value: cert.signatureAlgorithm.parameterText)
                InfoRow(label: "长度", value: "\(cert.signatureBytes.count) 字节")
                if let components = sm2Components {
                    InfoRow(label: "r", value: components.r, mono: true)
                    InfoRow(label: "s", value: components.s, mono: true)
                }
                MonoBlock(text: ASN1Node.hex(cert.signatureBytes))
            }
        }
    }

    private var sm2Components: (r: String, s: String)? {
        guard let nodes = try? ASN1Parser.parse(cert.signatureBytes),
              let sequence = nodes.first, sequence.children.count == 2,
              let r = sequence.children[0].integerBytes,
              let s = sequence.children[1].integerBytes else { return nil }
        return (ASN1Node.hex(r), ASN1Node.hex(s))
    }

    private var extensionsCard: some View {
        Card("扩展（\(cert.extensions.count) 项）") {
            if cert.extensions.isEmpty {
                Text("无扩展").font(.system(size: 12)).foregroundStyle(.secondary)
            } else {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 210), spacing: 7, alignment: .leading)], alignment: .leading, spacing: 7) {
                    ForEach(cert.extensions.indices, id: \.self) { index in
                        extensionChip(cert.extensions[index])
                    }
                }
            }
        }
    }

    private func extensionChip(_ ext: X509Extension) -> some View {
        HStack(spacing: 6) {
            Image(systemName: ext.critical ? "exclamationmark.shield.fill" : "shield")
                .font(.system(size: 9.5))
                .foregroundStyle(ext.critical ? Color.orange : Color.secondary.opacity(0.7))
            Text(ext.name)
                .font(.system(size: 11))
                .lineLimit(1)
            if ext.critical {
                Badge(text: "关键", color: .orange)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(Color(nsColor: .textBackgroundColor).opacity(0.55))
        )
        .help("\(ext.name)（\(ext.oid)）")
    }
}

// MARK: - CRL

struct CRLOverviewView: View {
    let crl: X509CRL

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            Card("CRL 摘要") {
                VStack(alignment: .leading, spacing: 7) {
                    HStack(spacing: 8) {
                        Badge(text: "证书撤销列表", color: .indigo, icon: "list.bullet.rectangle")
                        Spacer()
                    }
                    InfoRow(label: "版本", value: crl.versionName)
                    InfoRow(label: "签名算法", value: "\(crl.signatureAlgorithm.name)（\(crl.signatureAlgorithm.oid)）")
                    InfoRow(label: "CRL Number", value: crl.crlNumber ?? "无", mono: true)
                    InfoRow(label: "撤销条目", value: "\(crl.revokedEntries.count) 条")
                    InfoRow(label: "SHA-256", value: crl.fingerprintSHA256, mono: true)
                }
            }
            Card("颁发者") {
                VStack(alignment: .leading, spacing: 7) {
                    InfoRow(label: "0034 顺序", value: crl.issuer.gmOrderedString)
                    InfoRow(label: "编码顺序", value: crl.issuer.encodedString)
                }
            }
            Card("更新时间") {
                VStack(alignment: .leading, spacing: 7) {
                    InfoRow(
                        label: "thisUpdate",
                        value: "\(crl.thisUpdate.typeName) \(crl.thisUpdate.original)  →  \(crl.thisUpdate.display)",
                        mono: true
                    )
                    if let nextUpdate = crl.nextUpdate {
                        InfoRow(
                            label: "nextUpdate",
                            value: "\(nextUpdate.typeName) \(nextUpdate.original)  →  \(nextUpdate.display)",
                            mono: true
                        )
                    } else {
                        InfoRow(label: "nextUpdate", value: "缺省（依赖方应自行决定缓存策略）")
                    }
                }
            }
        }
    }
}

struct CRLStructureView: View {
    let crl: X509CRL

    var body: some View {
        Card("CRL 字段") {
            FieldTable(rows: [
                ("version", crl.versionName),
                ("signature（tbs）", "\(crl.tbsSignature.name)（\(crl.tbsSignature.oid)）"),
                ("issuer", crl.issuer.encodedString),
                ("thisUpdate", "\(crl.thisUpdate.typeName) \(crl.thisUpdate.original)"),
                ("nextUpdate", crl.nextUpdate.map { "\($0.typeName) \($0.original)" } ?? "缺省"),
                ("revokedCertificates", "\(crl.revokedEntries.count) 条"),
                ("crlExtensions", "\(crl.extensions.count) 项"),
                ("signatureAlgorithm", "\(crl.signatureAlgorithm.name)（\(crl.signatureAlgorithm.oid)）"),
                ("signatureValue", "\(crl.signatureBytes.count) 字节"),
            ])
        }
    }
}

struct RevokedListView: View {
    let crl: X509CRL

    var body: some View {
        Card("撤销条目（\(crl.revokedEntries.count) 条）") {
            if crl.revokedEntries.isEmpty {
                Text("该 CRL 中没有任何撤销证书。").font(.system(size: 12)).foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 0) {
                    HStack(spacing: 10) {
                        Text("序列号").font(.system(size: 11, weight: .semibold)).frame(width: 220, alignment: .leading)
                        Text("撤销时间").font(.system(size: 11, weight: .semibold)).frame(width: 190, alignment: .leading)
                        Text("原因").font(.system(size: 11, weight: .semibold)).frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 5)
                    Divider()
                    ForEach(crl.revokedEntries.indices, id: \.self) { index in
                        let entry = crl.revokedEntries[index]
                        HStack(alignment: .top, spacing: 10) {
                            Text("0x\(entry.serialHex)")
                                .font(.system(size: 11.5, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(width: 220, alignment: .leading)
                            Text(entry.revocationDate.display)
                                .font(.system(size: 11.5))
                                .frame(width: 190, alignment: .leading)
                            Text(entry.reasonText ?? "未指定")
                                .font(.system(size: 11.5))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(.vertical, 6)
                        if index < crl.revokedEntries.count - 1 {
                            Divider().opacity(0.4)
                        }
                    }
                }
            }
        }
    }
}

// MARK: - 结构字段

struct CertificateStructureView: View {
    let cert: X509Certificate

    var body: some View {
        Card("TBSCertificate 字段") {
            FieldTable(rows: rows, monoColumns: [1, 2, 9])
        }
    }

    private var rows: [(String, String)] {
        var result: [(String, String)] = [
            ("version", cert.versionName),
            ("serialNumber", "0x\(cert.serialHex)"),
            ("signature（tbs 内）", "\(cert.tbsSignature.name)（\(cert.tbsSignature.oid)）"),
            ("issuer", cert.issuer.encodedString),
            ("validity.notBefore", "\(cert.notBefore.typeName) \(cert.notBefore.original)"),
            ("validity.notAfter", "\(cert.notAfter.typeName) \(cert.notAfter.original)"),
            ("subject", cert.subject.isEmpty ? "（空）" : cert.subject.encodedString),
            ("subjectPublicKeyInfo.algorithm", "\(cert.spki.algorithmName)（\(cert.spki.algorithmOID)）"),
            ("subjectPublicKeyInfo.key", "\(cert.spki.keyBytes.count) 字节"),
            ("issuerUniqueID", cert.hasIssuerUID ? "存在" : "无"),
            ("subjectUniqueID", cert.hasSubjectUID ? "存在" : "无"),
            ("extensions", "\(cert.extensions.count) 项"),
            ("signatureAlgorithm（外层）", "\(cert.signatureAlgorithm.name)（\(cert.signatureAlgorithm.oid)）"),
            ("signatureValue", "\(cert.signatureBytes.count) 字节"),
        ]
        if let curveOID = cert.spki.curveOID {
            result.insert(("subjectPublicKeyInfo.曲线", "\(cert.spki.curveName ?? "")（\(curveOID)）"), at: 8)
        }
        return result
    }
}

// MARK: - 名称

struct NamesView: View {
    let cert: X509Certificate

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            HStack(alignment: .top, spacing: 13) {
                dnCard(title: "主体 · 0034 建议顺序", text: cert.subject.gmOrderedString)
                dnCard(title: "主体 · 证书编码顺序", text: cert.subject.encodedString)
            }
            HStack(alignment: .top, spacing: 13) {
                dnCard(title: "颁发者 · 0034 建议顺序", text: cert.issuer.gmOrderedString)
                dnCard(title: "颁发者 · 证书编码顺序", text: cert.issuer.encodedString)
            }
            attributesCard(title: "主体属性明细", dn: cert.subject)
            attributesCard(title: "颁发者属性明细", dn: cert.issuer)
        }
    }

    private func dnCard(title: String, text: String) -> some View {
        Card(title) {
            Text(text.isEmpty ? "（空）" : text)
                .font(.system(size: 12))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func attributesCard(title: String, dn: DistinguishedName) -> some View {
        Card(title) {
            if dn.attributes.isEmpty {
                Text("（无属性）").font(.system(size: 12)).foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(dn.attributes.indices, id: \.self) { index in
                        let attribute = dn.attributes[index]
                        HStack(alignment: .top, spacing: 10) {
                            Text(attribute.shortName)
                                .font(.system(size: 11.5, weight: .medium))
                                .frame(width: 110, alignment: .leading)
                            Text(attribute.value)
                                .font(.system(size: 12))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Text(attribute.oid)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.tertiary)
                                .frame(width: 130, alignment: .trailing)
                            Text(attribute.valueType)
                                .font(.system(size: 10))
                                .foregroundStyle(.tertiary)
                                .frame(width: 110, alignment: .trailing)
                        }
                        .padding(.vertical, 5)
                        if index < dn.attributes.count - 1 {
                            Divider().opacity(0.4)
                        }
                    }
                }
            }
        }
    }
}

// MARK: - 扩展

struct ExtensionsView: View {
    let extensions: [X509Extension]

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if extensions.isEmpty {
                Card {
                    Text("该对象没有扩展域。").font(.system(size: 12)).foregroundStyle(.secondary)
                }
            } else {
                ForEach(extensions.indices, id: \.self) { index in
                    ExtensionRow(ext: extensions[index])
                }
            }
        }
    }
}

struct ExtensionRow: View {
    let ext: X509Extension
    @State private var expanded = true

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.12)) { expanded.toggle() }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: expanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Text(ext.name)
                        .font(.system(size: 12.5, weight: .semibold))
                    if ext.critical {
                        Badge(text: "关键", color: .orange)
                    }
                    Spacer()
                    Text(ext.oid)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.tertiary)
                }
                .padding(10)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if expanded {
                VStack(alignment: .leading, spacing: 7) {
                    ForEach(ext.fields.indices, id: \.self) { index in
                        HStack(alignment: .top, spacing: 10) {
                            Text(ext.fields[index].label)
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                                .frame(width: 150, alignment: .leading)
                            Text(ext.fields[index].value)
                                .font(.system(size: 11.5, design: ext.fields[index].mono ? .monospaced : .default))
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    MonoBlock(text: "原始值：" + ASN1Node.hex(ext.valueBytes), fontSize: 10.5)
                }
                .padding(.horizontal, 10)
                .padding(.bottom, 10)
            }
        }
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 0.6)
        )
    }
}

// MARK: - 合规检查

struct ComplianceView: View {
    let analysis: CertificateAnalysis
    @State private var filter: Filter = .all

    private enum Filter: String, CaseIterable {
        case all = "全部"
        case fail = "不符合"
        case warn = "需确认"
        case pass = "符合"
    }

    private var filtered: [ComplianceCheck] {
        switch filter {
        case .all: return analysis.checks
        case .fail: return analysis.checks.filter { $0.level == .fail }
        case .warn: return analysis.checks.filter { $0.level == .warn }
        case .pass: return analysis.checks.filter { $0.level == .pass }
        }
    }

    private func count(of filter: Filter) -> Int {
        switch filter {
        case .all: return analysis.checks.count
        case .fail: return analysis.failCount
        case .warn: return analysis.warnCount
        case .pass: return analysis.passCount
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            summaryCard
            HStack(spacing: 4) {
                ForEach(Filter.allCases, id: \.self) { item in
                    Button {
                        filter = item
                    } label: {
                        HStack(spacing: 5) {
                            Text(item.rawValue)
                                .font(.system(size: 11.5, weight: filter == item ? .semibold : .regular))
                            Text("\(count(of: item))")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(
                            RoundedRectangle(cornerRadius: 6)
                                .fill(filter == item ? Color.accentColor.opacity(0.14) : Color.clear)
                        )
                        .foregroundStyle(filter == item ? Color.accentColor : Color.primary)
                    }
                    .buttonStyle(.plain)
                }
                Spacer()
            }
            ForEach(filtered.indices, id: \.self) { index in
                CheckRow(check: filtered[index])
            }
        }
    }

    private var summaryCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 9) {
                HStack(spacing: 9) {
                    Image(systemName: analysis.overallLevel.symbol)
                        .font(.system(size: 18))
                        .foregroundStyle(color)
                    Text(analysis.overallText)
                        .font(.system(size: 14, weight: .semibold))
                    Spacer()
                    Text("证书角色：\(analysis.kind.title)")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                }
                HStack(spacing: 7) {
                    Badge(text: "符合 \(analysis.passCount)", color: .green)
                    Badge(text: "不符合 \(analysis.failCount)", color: .red)
                    Badge(text: "需确认 \(analysis.warnCount)", color: .orange)
                }
                Text("检查项基于 GM/T 0015-2012 的证书结构与扩展要求、GM/T 0034-2014 第 5.4 条的 DN 排列要求。只核对结构与字段编码，不验证签名有效性。")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.tertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var color: Color {
        switch analysis.overallLevel {
        case .pass: return .green
        case .fail: return .red
        case .warn: return .orange
        case .notApplicable: return .gray
        }
    }
}

// MARK: - 原始视图

struct ASN1View: View {
    let der: [UInt8]

    private var rendered: String {
        guard let nodes = try? ASN1Parser.parse(der) else {
            return "ASN.1 解析失败"
        }
        return ASN1Tree.render(nodes)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("偏移 / 标签 / 类型 / 内容。证书结构便于对照 GM/T 0015 的 ASN.1 定义。")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            MonoBlock(text: rendered, fontSize: 11)
        }
    }
}

struct HexView: View {
    let der: [UInt8]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("全部 \(der.count) 字节（DER 编码）")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            MonoBlock(text: HexDump.render(der), fontSize: 11)
        }
    }
}
