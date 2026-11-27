import SwiftUI
import AppKit
import UniformTypeIdentifiers

enum Clipboard {
    static func copy(_ text: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
    }
}

/// 圆角卡片容器
struct Card<Content: View>: View {
    private let title: String?
    private let content: Content

    init(_ title: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            if let title = title {
                Text(title)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            content
        }
        .padding(13)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 9)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 9)
                .stroke(Color(nsColor: .separatorColor).opacity(0.7), lineWidth: 0.6)
        )
    }
}

/// 标签胶囊
struct Badge: View {
    let text: String
    var color: Color = .secondary
    var icon: String?

    var body: some View {
        HStack(spacing: 3) {
            if let icon = icon {
                Image(systemName: icon).font(.system(size: 9, weight: .bold))
            }
            Text(text).font(.system(size: 10.5, weight: .semibold))
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 2.5)
        .background(Capsule().fill(color.opacity(0.14)))
        .foregroundStyle(color)
    }
}

/// 标签 + 值 的一行
struct InfoRow: View {
    let label: String
    let value: String
    var mono: Bool = false
    var labelWidth: CGFloat = 92

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Text(label)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                .frame(width: labelWidth, alignment: .leading)
            Text(value)
                .font(.system(size: 12, weight: .regular, design: mono ? .monospaced : .default))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contextMenu {
            Button("复制值") { Clipboard.copy(value) }
            Button("复制「\(label)：\(value)」") { Clipboard.copy("\(label)：\(value)") }
        }
    }
}

/// 等宽文本块
struct MonoBlock: View {
    let text: String
    var fontSize: CGFloat = 11.5

    var body: some View {
        Text(text)
            .font(.system(size: fontSize, design: .monospaced))
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(9)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(Color(nsColor: .textBackgroundColor).opacity(0.6))
            )
    }
}

/// 检查等级徽标
struct LevelBadge: View {
    let level: CheckLevel

    private var color: Color {
        switch level {
        case .pass: return .green
        case .fail: return .red
        case .warn: return .orange
        case .notApplicable: return .gray
        }
    }

    var body: some View {
        Badge(text: level.rawValue, color: color, icon: level.symbol)
    }
}

/// 一条检查结果
struct CheckRow: View {
    let check: ComplianceCheck

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: check.level.symbol)
                .font(.system(size: 13))
                .foregroundStyle(color)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(check.title)
                        .font(.system(size: 12.5, weight: .semibold))
                    LevelBadge(level: check.level)
                }
                Text(check.detail)
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Text("依据：\(check.reference)")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .contextMenu {
            Button("复制这条检查") {
                Clipboard.copy("[\(check.level.rawValue)] \(check.title)\n\(check.detail)\n依据：\(check.reference)")
            }
        }
    }

    private var color: Color {
        switch check.level {
        case .pass: return .green
        case .fail: return .red
        case .warn: return .orange
        case .notApplicable: return .gray
        }
    }
}

/// 字段表格
struct FieldTable: View {
    let rows: [(String, String)]
    var monoColumns: Set<Int> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(rows.indices, id: \.self) { index in
                let row = rows[index]
                HStack(alignment: .top, spacing: 10) {
                    Text(row.0)
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                        .frame(width: 132, alignment: .leading)
                    Text(row.1)
                        .font(.system(size: 12, design: monoColumns.contains(index) ? .monospaced : .default))
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.vertical, 5)
                .contextMenu {
                    Button("复制值") { Clipboard.copy(row.1) }
                }
                if index < rows.count - 1 {
                    Divider().opacity(0.4)
                }
            }
        }
    }
}

/// 空状态引导
struct EmptyStateView: View {
    @EnvironmentObject private var state: AppState
    let isTargeted: Bool

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "checkmark.seal.text.page")
                .font(.system(size: 54, weight: .light))
                .foregroundStyle(.tertiary)
            VStack(spacing: 7) {
                Text("把证书文件拖到这里")
                    .font(.system(size: 17, weight: .semibold))
                Text("支持 .cer .crt .der .pem .crl .p7b，也可从剪贴板粘贴 PEM 或 Base64")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 10) {
                Button {
                    OpenPanel.present { urls in
                        state.load(urls: urls)
                    }
                } label: {
                    Label("打开文件…", systemImage: "folder")
                }
                .keyboardShortcut("o", modifiers: .command)

                Button {
                    state.loadClipboard()
                } label: {
                    Label("从剪贴板粘贴", systemImage: "doc.on.clipboard")
                }
            }
            .controlSize(.large)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(40)
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .strokeBorder(
                    isTargeted ? Color.accentColor : Color.secondary.opacity(0.35),
                    style: StrokeStyle(lineWidth: isTargeted ? 2 : 1.2, dash: [7, 6])
                )
                .padding(18)
        )
    }
}

enum OpenPanel {
    static func present(completion: @escaping ([URL]) -> Void) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.title = "选择证书或 CRL 文件"
        panel.message = "支持 DER / PEM 证书、CRL、PKCS#7 证书包"
        var types: [UTType] = [.data]
        for identifier in ["public.x509-certificate", "public.der", "public.pem"] {
            if let type = UTType(identifier) {
                types.append(type)
            }
        }
        panel.allowedContentTypes = types
        if panel.runModal() == .OK {
            completion(panel.urls)
        }
    }
}
