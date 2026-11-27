import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct RootView: View {
    @EnvironmentObject private var state: AppState
    @State private var isTargeted = false

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            if state.documents.isEmpty {
                EmptyStateView(isTargeted: isTargeted)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                HSplitView {
                    sidebar
                        .frame(minWidth: 210, idealWidth: 240, maxWidth: 320)
                    detailPane
                        .frame(minWidth: 620)
                }
            }
            if let message = state.errorMessage {
                errorBar(message)
            }
        }
        .frame(minWidth: 980, minHeight: 620)
        .onDrop(of: [UTType.fileURL], isTargeted: $isTargeted) { providers in
            handleDrop(providers)
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            Image(systemName: "checkmark.seal.fill")
                .font(.system(size: 14))
                .foregroundStyle(Color.accentColor)
            Text("证书查看器")
                .font(.system(size: 13, weight: .semibold))
            Text("GM/T 0015 · GM/T 0034")
                .font(.system(size: 10.5))
                .foregroundStyle(.tertiary)
            Spacer()
            Button {
                OpenPanel.present { urls in
                    state.load(urls: urls)
                }
            } label: {
                Label("打开", systemImage: "folder")
            }
            .keyboardShortcut("o", modifiers: .command)

            Button {
                state.loadClipboard()
            } label: {
                Label("粘贴", systemImage: "doc.on.clipboard")
            }
            .keyboardShortcut("v", modifiers: [.command, .shift])

            if !state.documents.isEmpty {
                Button {
                    state.clear()
                } label: {
                    Label("清空", systemImage: "trash")
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }

    private var sidebar: some View {
        List(selection: $state.selectedID) {
            Section {
                ForEach(state.documents) { item in
                    DocumentRow(item: item)
                        .tag(item.id)
                }
            } header: {
                Text("已加载 \(state.documents.count) 个对象")
                    .font(.system(size: 10.5))
            }
        }
        .listStyle(.sidebar)
    }

    @ViewBuilder private var detailPane: some View {
        if let item = state.selectedItem {
            DetailView(item: item)
        } else {
            VStack(spacing: 8) {
                Image(systemName: "hand.point.left")
                    .font(.system(size: 22))
                    .foregroundStyle(.tertiary)
                Text("从左侧选择一个证书或 CRL")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func errorBar(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            Text(message)
                .font(.system(size: 11.5))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button {
                state.errorMessage = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .semibold))
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.12))
    }

    private func handleDrop(_ providers: [NSItemProvider]) -> Bool {
        guard !providers.isEmpty else { return false }
        let group = DispatchGroup()
        var urls: [URL] = []
        for provider in providers {
            group.enter()
            _ = provider.loadObject(ofClass: URL.self) { url, _ in
                if let url = url {
                    urls.append(url)
                }
                group.leave()
            }
        }
        group.notify(queue: .main) {
            if !urls.isEmpty {
                state.load(urls: urls)
            }
        }
        return true
    }
}

struct DocumentRow: View {
    @EnvironmentObject private var state: AppState
    let item: DocumentItem

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: item.iconName)
                .font(.system(size: 12))
                .foregroundStyle(item.kind == .crl ? Color.purple : Color.accentColor)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title)
                    .font(.system(size: 12, weight: .medium))
                    .lineLimit(1)
                Text(item.subtitle)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 2)
        .contextMenu {
            Button("复制指纹") {
                Clipboard.copy(item.certificate?.fingerprintSHA256 ?? item.crl?.fingerprintSHA256 ?? "")
            }
            Button("从列表移除") {
                state.remove(id: item.id)
            }
        }
    }
}
