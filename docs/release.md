# CertViewer 发布流程

## 测试安装包

推送 `main` 或手动运行 **CertViewer packages**。三个构建任务分别产出 NSIS、Universal DMG 和 AppImage，包可在该次 Actions 的 Artifacts 区下载。测试包用于安装和导入验收。应用内更新需要带签名更新配置的构建。

从下载的安装包开始验收。在 Windows 11 x64、Apple Silicon 和 Intel Mac、Ubuntu 22.04 和 24.04 x64 上检查首次运行、断网打开 SM2/CRL/PKCS#7、旧版到新版的覆盖安装。更新构建还要验证升级、重启、错误签名拒绝和网络中断。

### 无扩展名文件的导入验收

将 `Samples/timestamps/gm.tsr` 复制到临时目录，副本命名为 `response`，不加扩展名。在 macOS 上点击「打开文件」，直接在列表中点选副本，确认「打开」按钮可用。打开后应显示国密 SignedData、SM3 摘要和通过的 SM2 令牌签名。拖放、粘贴或直接输入完整路径都无法覆盖列表置灰的问题。

再用「打开文件」同时选择一份有效时间戳和一份无法解析的普通文本，确认有效项可查看，失败项有独立提示。

## 公开预览版

用 **CertViewer installation checks** 验收构建任务的三端安装包。通过后用仓库维护者身份为该次构建的提交创建并推送预览标签，再运行 **Publish CertViewer preview**，填入构建和验收编号以及预览序号。流程核对两次运行对应同一批文件，上传三个安装包和 `SHA256SUMS.txt`，再公开 GitHub 预览版，例如 `0.1.0-preview.1`。

预览版的发布页记录签名状态和验收结果，用户可手动下载及升级。正式应用的稳定更新从正式 Release 读取签名更新清单。

## 配置正式包签名

在仓库的 **Settings → Secrets and variables → Actions** 配置以下值。正式更新签名私钥与平台签名凭据分别保管，只公开更新公钥。

| 用途 | 配置 |
| --- | --- |
| Tauri 更新签名 | Variables 添加 `TAURI_UPDATER_PUBLIC_KEY`，值为 Tauri 生成的 `.pub` 文件内容。Secrets 添加 `TAURI_SIGNING_PRIVATE_KEY` 和 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`。在安全位置备份对应密钥。 |
| macOS | Secrets 添加 `APPLE_CERTIFICATE`（Developer ID Application `.p12` 的 Base64）、`APPLE_CERTIFICATE_PASSWORD`、`APPLE_SIGNING_IDENTITY`、`APPLE_API_ISSUER`、`APPLE_API_KEY`（Key ID）和 `APPLE_API_KEY_P8`（公证 API 私钥内容）。 |
| Windows | 当前流程支持可在托管 runner 导入的 Authenticode PFX。Secrets 添加 `WINDOWS_CERTIFICATE_BASE64` 和 `WINDOWS_CERTIFICATE_PASSWORD`。使用硬件或云签名时，签名步骤须接入对应服务，进入更新签名前应完成 Authenticode 签名。 |

更新密钥可用 `npm run tauri -- signer generate -w <安全路径>/certviewer-release.key` 生成。 [Tauri 更新签名](https://v2.tauri.app/plugin/updater/#signing-updates) · [macOS 签名](https://v2.tauri.app/distribute/sign/macos/) · [Windows 签名](https://v2.tauri.app/distribute/sign/windows/)

## 从标签到 Release

1. 在 `package.json` 提升版本并同步 npm 锁文件，在 `CHANGELOG.md` 添加 `## 版本号` 一节。应用和 CLI 显示同一版本。
2. 打并推送与该版本对应的 `v` 标签。平台签名、Tauri 更新签名和三端包齐全后，Actions 汇总生成 `latest.json`、`SHA256SUMS.txt`，上传到草稿 Release。
3. 验收安装和升级。将草稿发布为最新版。正式应用的更新地址会跟随最新的正式 Release。README 的「所有版本」入口展示已发布版本。
4. 遇到严重回归时暂停分发问题版本，再用更高版本号发布修复。已有用户可用对应平台安装包离线恢复。

正式 Release 中 macOS 的 DMG 用于安装，`.app.tar.gz` 用于应用更新。Windows 的 NSIS 和 Linux 的 AppImage 同时用于首次安装与更新。macOS 两种架构共用 Universal 更新包。
