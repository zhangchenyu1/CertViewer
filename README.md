# CertViewer · 证书查看器

跨平台 X.509 证书与 RFC 3161 时间戳工具。支持 SM2、RSA 和 ECDSA，用于查看证书字段、比对签名与加密双证书、排查 ASN.1 编码。

[下载 0.5.2 预览版](https://github.com/zhangchenyu1/CertViewer/releases/tag/0.5.2-preview.1) · [所有版本](https://github.com/zhangchenyu1/CertViewer/releases) · [发布流程](docs/release.md) · [更新记录](CHANGELOG.md)

## 安装

首次使用请下载 0.5.2 预览版，已包含前面各版的功能。预览版需要手动升级。Windows 安装包尚未签名，macOS 应用没有 Developer ID 签名或公证，系统可能阻止打开。

| 预览版 | 新增功能 | 安装与启动验收 |
| --- | --- | --- |
| [0.5.2](https://github.com/zhangchenyu1/CertViewer/releases/tag/0.5.2-preview.1) | 在「打开文件」中直接选择无扩展名的时间戳回包 | [六个环境](https://github.com/zhangchenyu1/CertViewer/actions/runs/52494833058) |
| [0.5.1](https://github.com/zhangchenyu1/CertViewer/releases/tag/0.5.1-preview.1) | 国密 SignedData 时间戳解析、SM2 验签和国密示例 | [六个环境](https://github.com/zhangchenyu1/CertViewer/actions/runs/52465582605) |
| [0.5.0](https://github.com/zhangchenyu1/CertViewer/releases/tag/0.5.0-preview.1) | PDF 文档时间戳、签名值时间戳和 JSON 报告 | [六个环境](https://github.com/zhangchenyu1/CertViewer/actions/runs/52243815458) |
| [0.4.0](https://github.com/zhangchenyu1/CertViewer/releases/tag/0.4.0-preview.1) | 生成申请、在线签发、记录查询和保存回包 | [六个环境](https://github.com/zhangchenyu1/CertViewer/actions/runs/52242066790) |
| [0.3.0](https://github.com/zhangchenyu1/CertViewer/releases/tag/0.3.0-preview.1) | RSA 与 SM2 离线验签、选择信任根并验证证书链 | [六个环境](https://github.com/zhangchenyu1/CertViewer/actions/runs/52242148141) |
| [0.2.0](https://github.com/zhangchenyu1/CertViewer/releases/tag/0.2.0-preview.1) | 时间戳解析、原文核对、申请与响应比对、在线复核 | [六个环境](https://github.com/zhangchenyu1/CertViewer/actions/runs/52246385776) |

在 GitHub Releases 的 Assets 区下载各平台安装包。预览版的签名状态和验收范围见发布说明。

| 平台 | 目标范围 | 操作 |
| --- | --- | --- |
| Windows | Windows 11 x64 | 双击 NSIS 安装包，安装到当前用户。安装包包含 WebView2 离线安装组件。 |
| macOS | macOS 13+，Apple Silicon 与 Intel | 打开 Universal DMG，将 CertViewer 拖入「应用程序」。 |
| Linux | Ubuntu 22.04、24.04 x64 | 将 AppImage 放在可写目录，赋予执行权限后运行。 |

Ubuntu 的 AppImage 需要 FUSE 2 兼容库。Ubuntu 22.04 和 24.04 分别使用软件包 `libfuse2` 和 `libfuse2t64`。最小系统如提示缺少 `libEGL.so.1`，需安装 `libegl1`。 [AppImage FUSE 说明](https://docs.appimage.org/user-guide/troubleshooting/fuse.html)

## 查看证书

- 点击「打开文件」，或将 `.cer`、`.crt`、`.der`、`.pem`、`.p7b`、`.p7c`、`.crl` 拖进窗口。PEM 中的多个块和 DER SignedData 中的证书、CRL 会逐项显示。可用「粘贴导入」粘贴 PEM 或 Base64 DER。
- 空白窗口的「证书示例」会载入一对公开的演示证书。可查看 OID、DER、扩展、指纹、吊销列表和双证书 Key Usage。
- 结构检查当前覆盖 RFC 5280 中可从单份证书或 CRL 核对的选定规则。签名、信任链和在线吊销验证需使用相应验证工具。GM/T 0015-2023 条目会在完成标准核对后加入。
- 单文件上限 16 MiB，每次选择最多 12 个文件。CRL 列表显示前 1,000 条，原始 DER 仍可翻页查看。CMS 证书包支持 DER 编码。

## 时间戳

1. 点击「时间戳示例」，选中 `rsa.tsr`、`sm2.tsr` 或 `gm.tsr`。在「核对原文」输入 `abc`，不加换行，点击「核对原文」。增加换行后重新核对应提示不一致。
2. 可用「打开文件」直接选择无扩展名的回包（如 `response`），也可以拖入文件或粘贴标准 Base64。客户端按内容识别 TSQ 申请、完整 TSR 响应和独立 TST 令牌。只有摘要，无法还原原文。原文文件从本机流式读取，按字节计算。文本使用 UTF-8，换行使用 LF。
3. 同时打开申请和响应可比对算法、摘要、随机数及请求中指定的策略。缺少随机数时，仅凭摘要无法证明唯一对应。保存按钮保留原始报文字节，十六进制和 Base64 切换只影响显示。
4. 「在线复核」输入服务前缀，例如 `https://example.org/timestamp/ts/timestamp`，再填完整 Authorization 请求头值。客户端追加 `/verifTSP`。摘要一致且主动确认后才会发送完整 TSR、独立计算的摘要与算法，不发送原文。服务端结果不代替本地签名与链验证。

### 离线验签

支持 CMS SignedData（`1.2.840.113549.1.7.2`）和国密 SignedData（`1.2.156.10197.6.1.4.2.2`）封装的 TSTInfo。国密封装检查 SM2 公钥、SM3 签名摘要和 SM2 或 SM3withSM2 签名算法。仅在调用 OpenSSL 验签时适配 ContentInfo 外层，保留内部 SignedData 字节。详情和 JSON 报告中的 `signedDataOid` 对应收到的原始封装。

「令牌签名与信任」分别显示 CMS 签名、TSTInfo 摘要、ESS 标识、时间戳专用 EKU、签发时有效期。签名人按 SignerIdentifier 选择。用「打开文件」导入签名证书和中间证书，回到响应后选定信任根并点击「重新验证」。示例根仅供演示，勿安装到系统。只使用本次选择的根，按令牌声称的签发时间构建证书链，不查询历史吊销、可信时钟或 TSA 策略。

### 签发与查询

「新建申请」选择摘要算法，计算原文摘要，按需填写策略 OID，默认加入随机数并请求返回证书。生成 TSQ 后可保存，或展开「向 TSA 申请签发」。标准接口使用二进制 TSQ，可选自定义完整 TSA 地址。使用上述服务前缀时，签发接口按选择追加 `/rfc3161`、`/rfc3161SM2`、`/rfc3161V2`、`/issue` 或 `/sm2`。V2 使用 Basic，JSON 接口使用 Bearer。内置服务支持 SHA-1、SHA-256、SHA-512 和 SM3。SHA-384 可用于本地核验和支持该算法的自定义 RFC 3161 接口。确认签发可能产生费用和记录，超时不会自动重试。

在「签发记录」按 19 或 32 位流水号查询，或从响应页按 TSR 查询 `/search`。有回包的记录可打开并保存。在线接口只允许 HTTPS 和本机回环 HTTP，不跟随重定向。地址与凭据不写入磁盘。

### PDF 与报告

拖入 PDF 后，文档时间戳按 ByteRange 覆盖的修订字节计算摘要，签名值时间戳按 CMS 签名值计算。每个时间戳单独列出，有后续修订时显示范围提示。支持十六进制 Contents、两段 ByteRange 的未加密 PDF。未验证 PDF 签署人身份与文档签名。选中时间戳后可导出 JSON 分项报告，包含文件名和证据指纹，不含原文、认证信息或服务地址。

### 复核演示样本

点「时间戳示例」加载 [RSA 与 SM2 样本](Samples/timestamps)。原文的十六进制表示为 `61 62 63`。选 `sm2.tsr`，输入 `abc`，点击「核对原文」。SM3 摘要应为 `66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0`。把原文改成 `abcd` 再核对，客户端会提示摘要不一致并禁用在线复核。

要检查国密封装，选择 `gm.tsr`。在「令牌签名与信任」中选择 `CertViewer Demo gm Root` 并点击「重新验证」，证书链应通过。选择其他演示根时证书链应失败，令牌签名仍可单独通过。历史吊销状态保持「未确认」。

在仓库根目录可以用 OpenSSL 单独复核 SM2 令牌的 CMS 签名和演示根。

```bash
openssl ts -reply -in Samples/timestamps/sm2.tsr -token_out |
  openssl cms -verify -binary -inform DER -purpose timestampsign \
    -CAfile Samples/timestamps/sm2-root.pem -out /dev/null
```

实测 OpenSSL 4.1.1 的上述命令与 Bouncy Castle 1.76 的 `TimeStampToken.validate` 都通过。对同一组文件执行 `openssl ts -verify -in Samples/timestamps/sm2.tsr -queryfile Samples/timestamps/sm2.tsq -CAfile Samples/timestamps/sm2-root.pem`，该版本的 PKCS#7 路径报告签名失败。两种命令的检查范围不同，CMS 验签不包含申请与响应的关联检查。请同时核对原文摘要、随机数、签名证书和信任链。

## 升级

正式包在「帮助 → 检查更新」检查当前稳定版本。确认后下载签名更新包，校验通过后安装。离线环境下载相同平台的新版安装包后覆盖安装。Linux AppImage 保存在用户可写目录便于原地更新。

## 从源码构建

使用 Node.js 22.12+、当前稳定版 Rust 和对应平台的 Tauri 2 构建依赖。 [Tauri 环境要求](https://v2.tauri.app/start/prerequisites/)

```bash
npm ci
npm run tauri -- dev
cargo test --locked --workspace
npm run test:ui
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

Rust 构建内置 OpenSSL，需 Perl、C 编译器及 make，Windows 使用 MSVC 与原生 Perl。安装 npm 依赖时，如已安装默认路径的 Strawberry Perl 且没有项目级 Cargo 配置，会为当前工程生成本地 `.cargo/config.toml`。非默认安装可通过环境变量 `OPENSSL_SRC_PERL` 指定原生 perl.exe 路径。测试样本已包含在仓库中。重新生成时间戳样本需 OpenSSL 4、Python 3、JDK 17 和 Bouncy Castle 的 bcprov、bcpkix、bcutil（jdk18on 1.76）。将三个 jar 的绝对路径写入 BC_CLASSPATH 后运行 `Samples/generate-timestamps.sh <新目录>`，临时密钥在生成后清理。开发者可参考 [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html)、[RFC 5816](https://www.rfc-editor.org/rfc/rfc5816.html) 和 [ETSI EN 319 142-1](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf)。

本项目采用 [MIT 许可证](LICENSE)。
