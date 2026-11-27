import SwiftUI

/// 双证书成对比对：签名证书 + 加密证书
struct CompareView: View {
    @EnvironmentObject private var state: AppState
    let anchor: DocumentItem
    @State private var leftID: UUID?
    @State private var rightID: UUID?

    private var candidates: [DocumentItem] {
        state.documents.filter { $0.certificate != nil }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            Card("选择两张证书") {
                HStack(alignment: .top, spacing: 14) {
                    selector(title: "左侧（按签名证书解释）", selection: $leftID)
                    selector(title: "右侧（按加密证书解释）", selection: $rightID)
                }
                Text("提示：同时加载同一用户的签名证书与加密证书后会自动选中；也可手动选择任意两张证书对比。")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.tertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let left = certificate(leftID), let right = certificate(rightID) {
                PairCompareContent(left: left, right: right)
            } else {
                Card {
                    Text("请选择两张证书进行成对比对。")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .onAppear { applyDefaults() }
        .onChange(of: state.documents.count) { _ in applyDefaults() }
    }

    private func selector(title: String, selection: Binding<UUID?>) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            Picker("", selection: selection) {
                Text("未选择").tag(UUID?.none)
                ForEach(candidates) { item in
                    Text("\(item.title) · \(item.subtitle)").tag(UUID?.some(item.id))
                }
            }
            .labelsHidden()
            .frame(maxWidth: .infinity)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func certificate(_ id: UUID?) -> X509Certificate? {
        guard let id = id else { return nil }
        return state.documents.first { $0.id == id }?.certificate
    }

    private func applyDefaults() {
        if leftID == nil, let id = state.compareLeftID, candidates.contains(where: { $0.id == id }) {
            leftID = id
        }
        if rightID == nil, let id = state.compareRightID, candidates.contains(where: { $0.id == id }) {
            rightID = id
        }
        if leftID == nil, anchor.certificate != nil, anchor.analysis?.kind == .signature {
            leftID = anchor.id
        }
        if rightID == nil, anchor.certificate != nil, anchor.analysis?.kind == .encryption {
            rightID = anchor.id
        }
    }
}

struct PairCompareContent: View {
    let left: X509Certificate
    let right: X509Certificate

    private var pair: PairAnalyzer.PairResult {
        PairAnalyzer.compare(signatureCert: left, encryptionCert: right)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            checksCard
            keyUsageCard
            fieldsCard
        }
    }

    private var checksCard: some View {
        Card("成对性检查") {
            VStack(alignment: .leading, spacing: 9) {
                ForEach(pair.checks.indices, id: \.self) { index in
                    let check = pair.checks[index]
                    HStack(alignment: .top, spacing: 9) {
                        Image(systemName: check.level.symbol)
                            .font(.system(size: 12))
                            .foregroundStyle(color(check.level))
                            .frame(width: 16)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(check.title)
                                .font(.system(size: 12, weight: .semibold))
                            Text(check.detail)
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }
    }

    private var keyUsageCard: some View {
        Card("keyUsage 位对照（GM/T 0015 附录 C.3 签名证书 / C.4 加密证书）") {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 10) {
                    Text("用途位")
                        .font(.system(size: 11, weight: .semibold))
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text("左").font(.system(size: 11, weight: .semibold)).frame(width: 46)
                    Text("右").font(.system(size: 11, weight: .semibold)).frame(width: 46)
                    Text("0015 期望（签名/加密）")
                        .font(.system(size: 11, weight: .semibold))
                        .frame(width: 160, alignment: .trailing)
                }
                .foregroundStyle(.secondary)
                .padding(.vertical, 5)
                Divider()
                ForEach(OIDTable.keyUsageBits.indices, id: \.self) { index in
                    let bit = OIDTable.keyUsageBits[index]
                    HStack(spacing: 10) {
                        Text(bit.name)
                            .font(.system(size: 11.5))
                            .frame(maxWidth: .infinity, alignment: .leading)
                        mark(left.keyUsageBits.contains(bit.index))
                        mark(right.keyUsageBits.contains(bit.index))
                        Text(expectation(bit.index))
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(.tertiary)
                            .frame(width: 160, alignment: .trailing)
                    }
                    .padding(.vertical, 4)
                    if index < OIDTable.keyUsageBits.count - 1 {
                        Divider().opacity(0.35)
                    }
                }
            }
        }
    }

    private var fieldsCard: some View {
        Card("关键字段对照") {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(fieldRows.indices, id: \.self) { index in
                    let row = fieldRows[index]
                    HStack(alignment: .top, spacing: 10) {
                        Text(row.0)
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                            .frame(width: 92, alignment: .leading)
                        Text(row.1)
                            .font(.system(size: 11.5))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Text(row.2)
                            .font(.system(size: 11.5))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.vertical, 5)
                    if index < fieldRows.count - 1 {
                        Divider().opacity(0.35)
                    }
                }
            }
        }
    }

    private var fieldRows: [(String, String, String)] {
        [
            ("主体", left.subject.gmOrderedString, right.subject.gmOrderedString),
            ("颁发者", left.issuer.gmOrderedString, right.issuer.gmOrderedString),
            ("序列号", "0x\(left.serialHex)", "0x\(right.serialHex)"),
            ("公钥算法", left.spki.summary, right.spki.summary),
            ("公钥前 8 字节", ASN1Node.hex(Array(left.spki.keyBytes.prefix(8))), ASN1Node.hex(Array(right.spki.keyBytes.prefix(8)))),
            ("签名算法", left.signatureAlgorithm.name, right.signatureAlgorithm.name),
            ("有效期起", left.notBefore.display, right.notBefore.display),
            ("有效期止", left.notAfter.display, right.notAfter.display),
            ("SHA-256", left.fingerprintSHA256, right.fingerprintSHA256),
        ]
    }

    private func mark(_ value: Bool) -> some View {
        Text(value ? "1" : "0")
            .font(.system(size: 12, weight: .semibold, design: .monospaced))
            .foregroundStyle(value ? Color.accentColor : Color.secondary.opacity(0.55))
            .frame(width: 46)
    }

    private func expectation(_ index: Int) -> String {
        switch index {
        case 0, 1: return "签名 1 / 加密 0"
        case 2, 3, 4: return "签名 0 / 加密 1"
        default: return "0 / 0"
        }
    }

    private func color(_ level: CheckLevel) -> Color {
        switch level {
        case .pass: return .green
        case .fail: return .red
        case .warn: return .orange
        case .notApplicable: return .gray
        }
    }
}
