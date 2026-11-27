# CertViewer · 证书查看器

跨平台离线 X.509 证书查看器。支持 SM2、RSA 和 ECDSA，用于查看证书字段、比对签名与加密双证书、排查 ASN.1 编码。

[下载预览包](https://github.com/zhangchenyu1/CertViewer/actions/runs/45982108513#artifacts) · [正式版发布记录](https://github.com/zhangchenyu1/CertViewer/releases) · [发布流程](docs/release.md) · [更新记录](CHANGELOG.md)

## 安装

正式安装包会随 GitHub Release 提供。开发期间可通过构建成功的 GitHub Actions 任务下载测试安装包。

| 平台 | 目标范围 | 操作 |
| --- | --- | --- |
| Windows | Windows 11 x64 | 双击 NSIS 安装包，安装到当前用户。安装包包含 WebView2 离线安装组件。 |
| macOS | macOS 13+，Apple Silicon 与 Intel | 打开 Universal DMG，将 CertViewer 拖入「应用程序」。 |
| Linux | Ubuntu 22.04、24.04 x64 | 将 AppImage 放在可写目录，赋予执行权限后运行。 |

Ubuntu 的 AppImage 需要 FUSE 2 兼容库。Ubuntu 22.04 和 24.04 分别使用软件包 `libfuse2` 和 `libfuse2t64`。最小系统如提示缺少 `libEGL.so.1`，需安装 `libegl1`。 [AppImage FUSE 说明](https://docs.appimage.org/user-guide/troubleshooting/fuse.html)

## 查看证书

- 点击「打开文件」，或将 `.cer`、`.crt`、`.der`、`.pem`、`.p7b`、`.p7c`、`.crl` 拖进窗口。PEM 中的多个块和 DER SignedData 中的证书、CRL 会逐项显示。可用「从剪贴板导入」粘贴 PEM 或 Base64 DER。
- 空白窗口的「打开 SM2 示例」会载入一对公开的演示证书。可查看 OID、DER、扩展、指纹、吊销列表和双证书 Key Usage。
- 结构检查当前覆盖 RFC 5280 中可从单份证书或 CRL 核对的选定规则。签名、信任链和在线吊销验证需使用相应验证工具。GM/T 0015-2023 条目会在完成标准核对后加入。
- 单文件上限 16 MiB，每次选择最多 12 个文件。CRL 列表显示前 1,000 条，原始 DER 仍可翻页查看。CMS 证书包支持 DER 编码。

## 升级

正式包在「帮助 → 检查更新」检查当前稳定版本。确认后下载签名更新包，校验通过后安装。离线环境下载相同平台的新版安装包后覆盖安装。Linux AppImage 保存在用户可写目录便于原地更新。

## 从源码构建

使用 Node.js 22.12+、当前稳定版 Rust 和对应平台的 Tauri 2 构建依赖。 [Tauri 环境要求](https://v2.tauri.app/start/prerequisites/)

```bash
npm ci
npm run tauri -- dev
cargo test --locked -p certviewer-core
npm run test:release
```

按平台打本地测试包。

```bash
# macOS
npm run tauri -- build --bundles app,dmg -- --locked
# Windows
npm run tauri -- build --bundles nsis -- --locked
# Linux
npm run tauri -- build --bundles appimage -- --locked
```

命令行工具与界面使用同一套解析逻辑。

```bash
cargo run --locked -p certviewer-core --bin certviewer-cli -- --dump Samples/user-sign.pem Samples/chain.p7b
cargo run --locked -p certviewer-core --bin certviewer-cli -- --json Samples/demo.crl
```

`--json` 每个输入文件输出一行 JSON。解析失败或部分对象无法导入时退出码为 `1`，同时输出其余对象。公开样本可用 `./Samples/generate.sh <输出目录>` 重新生成，需要 OpenSSL 3.x。 [原 macOS SwiftUI 原型说明](docs/macos-prototype.md)

本项目采用 [MIT 许可证](LICENSE)。
