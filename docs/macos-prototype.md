> 这是原 SwiftUI 原型的历史说明。命令从项目根目录运行。

# 证书查看器（CertViewer）

macOS 原生证书查看工具，用 SwiftUI 编写，双击即可运行，不依赖 Java / Node / Electron，也不需要安装证书库。

它面向国密场景：既能看普通 RSA 证书，也能正确解析 SM2 证书，并按 **GM/T 0015-2012**（数字证书格式）和 **GM/T 0034-2014**（证书认证系统规范）做结构与编码层面的合规核对。

## 运行

```bash
open "Build/证书查看器.app"                       # 直接打开
open -a "$(pwd)/Build/证书查看器.app" 证书文件.pem  # 用指定文件打开
```

也可以把 `Build/证书查看器.app` 拖进「应用程序」文件夹。应用以 `LSHandlerRank = Alternate` 注册了 `.cer .crt .der .pem .p7b .p7c .crl`，所以在证书文件上右键「打开方式」就能看到它。

首次运行如果被 Gatekeeper 拦下（未做公证），右键应用 →「打开」即可；应用已做 ad-hoc 签名。

## 支持的输入

| 输入 | 说明 |
|---|---|
| PEM | `CERTIFICATE`、`TRUSTED CERTIFICATE`、`X509 CRL`、`PKCS7/CMS`；一个文件里多个块会拆成多个条目 |
| DER | 证书、CRL、PKCS#7 signedData（自动识别） |
| 混有前导文本的 PEM | 例如 `openssl ca` 输出的「Certificate: ...」文本 + PEM |
| 剪贴板 | PEM 文本或 Base64 的 DER（⇧⌘V） |
| 拖放 | 直接把文件拖进窗口，可多选 |

## 界面

左侧是已加载对象列表，右侧按标签页查看：

| 标签 | 内容 |
|---|---|
| 概览 | 证书角色判定、版本/序列号/算法、主体与颁发者（同时给出编码顺序和 0034 建议顺序）、有效期状态与剩余天数、公钥（SM2 曲线 / RSA 模数与指数）、签名值、SHA-1/SHA-256 指纹、扩展一览 |
| 结构字段 | TBSCertificate 逐字段对照 |
| 扩展 | 每个扩展的解码结果 + 原始 DER，关键扩展带标记 |
| 合规检查 | 按 GM/T 0015 / 0034 的规则逐项给出「符合 / 不符合 / 需确认 / 不适用」及依据条款 |
| 名称（DN） | 主体/颁发者的两种顺序对照 + 属性明细（OID、值类型） |
| ASN.1 树 | 带偏移量的完整 ASN.1 结构树，便于对照标准里的 ASN.1 定义 |
| 十六进制 | 全部 DER 字节的 hex + ASCII |
| 双证书比对 | 签名证书与加密证书成对核对：DN 一致性、公钥是否不同、用途匹配，以及 keyUsage 位对照表 |

快捷键：⌘O 打开、⇧⌘V 从剪贴板粘贴、⌘1–⌘8 切换标签页。

## 合规检查覆盖的规则

结构与编码（GM/T 0015-2012 第 5 章、附录 C）：

- 版本必须为 v3；序列号为正整数且不超过 20 字节
- `tbsCertificate.signature` 与 `signatureAlgorithm` 必须一致
- 有效期时间编码：2049 年及以前用 UTCTime、2050 年起用 GeneralizedTime，必须是 Zulu 时间且含秒
- 主体为空时，subjectAltName 必须存在且为关键扩展
- SM2 公钥参数必须是命名曲线 OID；RSA 参数应为 NULL
- SM2/ECDSA 的签名值必须是 DER `SEQUENCE { r, s }`
- 不使用 issuerUniqueID / subjectUniqueID；扩展 OID 不得重复
- keyUsage、basicConstraints 的关键度要求；签名证书/加密证书的用途位组合与附录 C.3/C.4 对照；双用途单证书会被标出
- 非关键扩展（SKI、AKI、CDP、AIA、certificatePolicies）不应被标为关键

系统与运行（GM/T 0034-2014 第 5.4 / 5.5 条）：

- DN 排列：CN 在最前、OU 在 O 前、L 在 S 前、C 在最后且值为 CN（非 SM2 证书只作提示，不算不符合）
- CRL 分发点必须是有效的 URL（http/https/ldap/ftp 且带主机名）

## 命令行模式

同一个可执行文件支持批量输出：

```bash
"Build/证书查看器.app/Contents/MacOS/CertViewer" --dump 证书.pem 证书包.p7b
```

输出结构化文本（含全部检查项与依据），可用于脚本化核对；有文件解析失败时退出码为 1。

## 已知限制

- **不做签名验签**：只核对结构与字段编码，验证「这张证书是否被 CA 正确签发」需要配套 SM2 验签能力（标准中对应 GM/T 0015 的签名计算部分），本工具未实现。
- 不支持 PKCS#12 / PFX、SM2 加密密钥对保护结构等**密钥容器**，只处理证书与 CRL。
- 不支持 BER 不定长编码（X.509 DER 场景不出现）；遇到会明确报错。
- 证书链构建、OCSP 实时查询、证书吊销状态在线校验均未实现，CRL 只做内容解析。
- 只编译了 arm64 版本，macOS 13 及以上可用。

## 构建

```bash
./build.sh
```

脚本用 `swiftc` 直接编译并打包成 `.app`，再做 ad-hoc 签名，不需要 Xcode 工程。产物在 `Build/证书查看器.app`。

```
CertViewer/
├── App/                 # 应用入口、Info.plist、图标
├── Sources/
│   ├── DER.swift        # ASN.1/DER 解析、十六进制转储
│   ├── OID.swift        # OID 名称表（算法/属性/扩展/曲线/用途）
│   ├── X509.swift       # 证书、CRL、PKCS#7 解析与扩展解码
│   ├── Compliance.swift # GM/T 0015 + 0034 规则集、双证书比对
│   ├── DocumentLoader.swift # PEM/DER/PKCS#7 输入识别
│   ├── CLIDump.swift    # --dump 命令行输出
│   ├── AppState.swift   # 界面状态
│   └── *View*.swift     # SwiftUI 界面
├── Samples/             # 演示样本（generate.sh 可重新生成）
├── Tools/render/        # 离屏渲染各标签页为 PNG，用于核对布局
└── build.sh
```

## 样本

`Samples/generate.sh` 用 OpenSSL 3.x 生成一套演示材料：

- `sm2-selfsigned.pem`：SM2 + SM3 自签证书，DN 顺序完全符合 0034
- `ca.pem`：SM2 根 CA（basicConstraints CA:TRUE，keyUsage keyCertSign+cRLSign）
- `user-sign.pem` / `user-enc.pem`：同一用户的签名证书与加密证书（keyUsage 分别为附录 C.3 / C.4 的组合）
- `user-sign-baddn.pem`：DN 顺序故意写错（C 在最前、CN 不在最前、OU 在 O 之后）的反例
- `demo.crl`：包含一次吊销（原因 cessationOfOperation）的 CRL
- `chain.p7b`：包含三张证书的 PKCS#7 证书包
- `rsa-roots.pem`：从 macOS 系统钥匙串导出的三张 RSA 根证书

样本私钥只用于本地演示，不要用于任何真实场景。
