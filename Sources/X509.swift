import Foundation
import CryptoKit

// MARK: - 错误

enum CertError: LocalizedError {
    case notCertificate
    case notCRL
    case notPKCS7
    case malformed(String)
    case empty

    var errorDescription: String? {
        switch self {
        case .notCertificate: return "数据不是有效的 X.509 证书结构"
        case .notCRL: return "数据不是有效的 X.509 CRL 结构"
        case .notPKCS7: return "数据不是有效的 PKCS#7 / CMS 结构"
        case .malformed(let detail): return "结构解析失败：\(detail)"
        case .empty: return "文件内容为空"
        }
    }
}

// MARK: - 时间

/// 证书中的时间值，保留原始编码字符串以便核对 UTCTime / GeneralizedTime 规则
struct TimeValue {
    let date: Date?
    let original: String
    let typeName: String
    let hasSeconds: Bool
    let hasZulu: Bool

    var display: String {
        guard let date = date else { return original }
        return TimeFormat.display(date)
    }

    /// 相对当前时间的剩余天数，负值表示已过期
    var remainingDays: Int? {
        guard let date = date else { return nil }
        return Calendar.current.dateComponents([.day], from: Date(), to: date).day
    }
}

enum TimeFormat {
    static let displayFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss 'UTC'"
        return formatter
    }()

    static func display(_ date: Date) -> String {
        displayFormatter.string(from: date)
    }

    static func parse(_ node: ASN1Node) -> TimeValue {
        let isUTC = node.tagNumber == 0x17
        let typeName = isUTC ? "UTCTime" : "GeneralizedTime"
        let text = String(bytes: node.rawContent, encoding: .utf8) ?? ""
        let parsed = parseText(text, isUTC: isUTC)
        return TimeValue(
            date: parsed.date,
            original: text,
            typeName: typeName,
            hasSeconds: parsed.hasSeconds,
            hasZulu: parsed.hasZulu
        )
    }

    private struct Parsed {
        var date: Date?
        var hasSeconds = false
        var hasZulu = false
    }

    private static func parseText(_ text: String, isUTC: Bool) -> Parsed {
        let chars = Array(text)
        var position = 0
        var result = Parsed()

        func readDigits(_ count: Int) -> Int? {
            var value = 0
            var read = 0
            while read < count && position < chars.count {
                let char = chars[position]
                guard char.isASCII, let digit = char.wholeNumberValue else { return nil }
                value = value * 10 + digit
                position += 1
                read += 1
            }
            return read == count ? value : nil
        }

        var year = 0
        if isUTC {
            guard let yy = readDigits(2) else { return result }
            year = yy < 50 ? 2000 + yy : 1900 + yy
        } else {
            guard let yyyy = readDigits(4) else { return result }
            year = yyyy
        }
        guard let month = readDigits(2), let day = readDigits(2),
              let hour = readDigits(2), let minute = readDigits(2) else { return result }

        var second = 0
        if position < chars.count, let _ = chars[position].wholeNumberValue, chars[position].isASCII {
            guard let ss = readDigits(2) else { return result }
            second = ss
            result.hasSeconds = true
        }

        var fraction = 0.0
        if position < chars.count, chars[position] == "." || chars[position] == "," {
            position += 1
            var scale = 0.1
            while position < chars.count, let digit = chars[position].wholeNumberValue, chars[position].isASCII {
                fraction += Double(digit) * scale
                scale /= 10
                position += 1
            }
        }

        var offsetMinutes = 0
        if position < chars.count {
            let char = chars[position]
            if char == "Z" {
                position += 1
                result.hasZulu = true
            } else if char == "+" || char == "-" {
                position += 1
                guard let hh = readDigits(2), let mm = readDigits(2) else { return result }
                offsetMinutes = (hh * 60 + mm) * (char == "+" ? 1 : -1)
            }
        }

        var components = DateComponents()
        components.year = year
        components.month = month
        components.day = day
        components.hour = hour
        components.minute = minute
        components.second = second

        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC") ?? TimeZone(secondsFromGMT: 0)!
        guard let base = calendar.date(from: components) else { return result }
        result.date = base.addingTimeInterval(-Double(offsetMinutes) * 60 + fraction)
        return result
    }
}

// MARK: - 名称（DN）

struct NameAttribute {
    let oid: String
    let shortName: String
    let value: String
    let valueType: String
}

struct RelativeDistinguishedName {
    let attributes: [NameAttribute]
}

struct DistinguishedName {
    let rdns: [RelativeDistinguishedName]

    var attributes: [NameAttribute] { rdns.flatMap { $0.attributes } }
    var isEmpty: Bool { attributes.isEmpty }

    var commonName: String? { attributes.first { $0.oid == "2.5.4.3" }?.value }
    var country: String? { attributes.first { $0.oid == "2.5.4.6" }?.value }
    var organization: String? { attributes.first { $0.oid == "2.5.4.10" }?.value }

    /// 按证书中编码顺序展示（DER 中 RDNSequence 的书写顺序）
    var encodedString: String {
        rdns.map { rdn in
            rdn.attributes.map { "\($0.shortName)=\($0.value)" }.joined(separator: "+")
        }.joined(separator: ", ")
    }

    /// 按 GM/T 0034-2014 第 5.4 条的排列要求展示：CN 最前、OU 在 O 前、L 在 S 前、C 最后
    var gmOrderedString: String {
        let flat = attributes
        let ranked = flat.enumerated().map { index, attribute -> (Int, Int, NameAttribute) in
            let rank: Int
            switch attribute.oid {
            case "2.5.4.3": rank = 0        // CN
            case "2.5.4.11": rank = 10      // OU
            case "2.5.4.10": rank = 20      // O
            case "2.5.4.7": rank = 30       // L
            case "2.5.4.8": rank = 40       // ST
            case "2.5.4.6": rank = 90       // C
            default: rank = 50
            }
            return (rank, index, attribute)
        }
        let sorted = ranked.sorted { lhs, rhs in
            lhs.0 == rhs.0 ? lhs.1 < rhs.1 : lhs.0 < rhs.0
        }
        return sorted.map { "\($0.2.shortName)=\($0.2.value)" }.joined(separator: ", ")
    }

    static func parse(_ node: ASN1Node) -> DistinguishedName {
        var rdns: [RelativeDistinguishedName] = []
        for setNode in node.children where setNode.tagNumber == 0x11 {
            var attributes: [NameAttribute] = []
            for sequence in setNode.children {
                guard sequence.children.count >= 2 else { continue }
                let oidNode = sequence.children[0]
                let valueNode = sequence.children[1]
                let oid = oidNode.oidValue ?? ""
                let shortName = OIDTable.attributes[oid] ?? oid
                let value = valueNode.stringValue ?? ASN1Node.hex(valueNode.rawContent)
                attributes.append(NameAttribute(
                    oid: oid,
                    shortName: shortName,
                    value: value,
                    valueType: valueNode.tagName
                ))
            }
            rdns.append(RelativeDistinguishedName(attributes: attributes))
        }
        return DistinguishedName(rdns: rdns)
    }
}

// MARK: - 算法标识

struct AlgorithmIdentifier {
    let oid: String
    let name: String
    let parameterNode: ASN1Node?

    var parameterOID: String? {
        parameterNode?.oidValue
    }

    var parameterText: String {
        guard let node = parameterNode else { return "无参数（absent）" }
        if node.isUniversal && node.tagNumber == 0x05 { return "NULL" }
        if let oid = node.oidValue {
            let name = OIDTable.curves[oid] ?? OIDTable.algorithms[oid] ?? OIDTable.digest[oid]
            return name.map { "OID \(oid)（\($0)）" } ?? "OID \(oid)"
        }
        return ASN1Node.hex(node.rawContent)
    }

    static func parse(_ node: ASN1Node?) -> AlgorithmIdentifier {
        guard let node = node, node.children.count >= 1 else {
            return AlgorithmIdentifier(oid: "", name: "（缺失）", parameterNode: nil)
        }
        let oid = node.children[0].oidValue ?? ""
        let name = OIDTable.algorithms[oid] ?? OIDTable.attributes[oid] ?? OIDTable.extensions[oid] ?? oid
        return AlgorithmIdentifier(oid: oid, name: name, parameterNode: node.children.count > 1 ? node.children[1] : nil)
    }
}

// MARK: - 公钥

struct SubjectPublicKeyInfo {
    let algorithmOID: String
    let algorithmName: String
    let curveOID: String?
    let curveName: String?
    let keyBytes: [UInt8]
    let keyBitLength: Int?
    let rsaModulus: [UInt8]?
    let rsaExponent: Int?
    let isSM2: Bool
    let hasParameters: Bool
    let parametersIsNull: Bool

    var pointX: [UInt8]? {
        guard keyBytes.count > 64, keyBytes[0] == 0x04 else { return nil }
        let half = (keyBytes.count - 1) / 2
        return Array(keyBytes[1..<(1 + half)])
    }

    var pointY: [UInt8]? {
        guard keyBytes.count > 64, keyBytes[0] == 0x04 else { return nil }
        let half = (keyBytes.count - 1) / 2
        return Array(keyBytes[(1 + half)...])
    }

    var summary: String {
        if isSM2 {
            return "SM2（\(keyBitLength ?? 256) 位）"
        }
        if let modulus = rsaModulus, let exponent = rsaExponent {
            return "RSA（\(Self.bitCount(modulus)) 位，指数 \(exponent)）"
        }
        if let curveName = curveName, let length = keyBitLength {
            return "\(algorithmName) / \(curveName)（\(length) 位）"
        }
        return "\(algorithmName)（\(keyBytes.count * 8) 位）"
    }

    static func bitCount(_ bytes: [UInt8]) -> Int {
        var value = bytes
        while value.first == 0x00 { value.removeFirst() }
        guard let first = value.first else { return 0 }
        return value.count * 8 - first.leadingZeroBitCount
    }

    static func parse(_ node: ASN1Node) -> SubjectPublicKeyInfo {
        let algorithm = node.children.first
        let oid = algorithm?.children.first?.oidValue ?? ""
        var curveOID: String?
        var hasParameters = false
        var parametersIsNull = false
        if let children = algorithm?.children, children.count > 1 {
            hasParameters = true
            curveOID = children[1].oidValue
            parametersIsNull = children[1].isUniversal && children[1].tagNumber == 0x05
        }
        let keyNode = node.children.count > 1 ? node.children[1] : nil
        let keyBytes = keyNode?.bitStringBytes ?? []

        var rsaModulus: [UInt8]?
        var rsaExponent: Int?
        var bitLength: Int?
        var isSM2 = false

        if oid == "1.2.156.10197.1.301" {
            isSM2 = true
            curveOID = curveOID ?? "1.2.156.10197.1.301"
            bitLength = keyBytes.count > 64 ? 256 : keyBytes.count * 8
        } else if oid == "1.2.840.10045.2.1" {
            if let inner = keyNode?.parseInner(), let point = inner.first, point.isUniversal, point.tagNumber == 0x03 {
                bitLength = point.bitStringBytes.count > 64 ? 256 : point.bitStringBytes.count * 8
            }
            if curveOID == "1.2.156.10197.1.301" {
                isSM2 = true
                bitLength = 256
            }
            if let curve = curveOID, curve == "1.3.132.0.34" { bitLength = 384 }
            if let curve = curveOID, curve == "1.3.132.0.35" { bitLength = 521 }
        } else if oid == "1.2.840.113549.1.1.1" {
            if let inner = keyNode?.parseInner(), inner.count == 1, inner[0].children.count == 2 {
                rsaModulus = inner[0].children[0].integerBytes
                rsaExponent = inner[0].children[1].integerValue
                if let modulus = rsaModulus {
                    bitLength = Self.bitCount(modulus)
                }
            }
        }

        return SubjectPublicKeyInfo(
            algorithmOID: oid,
            algorithmName: OIDTable.algorithms[oid] ?? oid,
            curveOID: curveOID,
            curveName: curveOID.flatMap { OIDTable.curves[$0] },
            keyBytes: keyBytes,
            keyBitLength: bitLength,
            rsaModulus: rsaModulus,
            rsaExponent: rsaExponent,
            isSM2: isSM2,
            hasParameters: hasParameters,
            parametersIsNull: parametersIsNull
        )
    }
}

// MARK: - 通用名称

struct GeneralNameValue {
    let typeName: String
    let value: String
    let tagNumber: UInt32
}

// MARK: - 扩展

struct ExtensionField {
    let label: String
    let value: String
    let mono: Bool

    init(_ label: String, _ value: String, mono: Bool = false) {
        self.label = label
        self.value = value
        self.mono = mono
    }
}

struct X509Extension {
    let oid: String
    let name: String
    let critical: Bool
    let valueBytes: [UInt8]
    let node: ASN1Node?
    let fields: [ExtensionField]

    var shortValue: String {
        fields.prefix(2).map { "\($0.label)：\($0.value)" }.joined(separator: "；")
    }

    static func parseList(_ sequencNode: ASN1Node?) -> [X509Extension] {
        guard let sequencNode = sequencNode else { return [] }
        return sequencNode.children.compactMap { node in
            guard node.children.count >= 2 else { return nil }
            let oid = node.children[0].oidValue ?? ""
            var index = 1
            var critical = false
            if node.children[index].tagNumber == 0x01 {
                critical = node.children[index].booleanValue ?? false
                index += 1
            }
            guard index < node.children.count else { return nil }
            let valueBytes = node.children[index].octetBytes
            let inner = node.children[index].parseInner()?.first
            let name = OIDTable.extensions[oid] ?? oid
            return X509Extension(
                oid: oid,
                name: name,
                critical: critical,
                valueBytes: valueBytes,
                node: inner,
                fields: ExtensionDecoder.decode(oid: oid, node: inner, raw: valueBytes)
            )
        }
    }
}

// MARK: - 证书

struct X509Certificate {
    let der: [UInt8]
    let version: Int?
    let serialBytes: [UInt8]
    let tbsSignature: AlgorithmIdentifier
    let issuer: DistinguishedName
    let notBefore: TimeValue
    let notAfter: TimeValue
    let subject: DistinguishedName
    let spki: SubjectPublicKeyInfo
    let hasIssuerUID: Bool
    let hasSubjectUID: Bool
    let extensions: [X509Extension]
    let signatureAlgorithm: AlgorithmIdentifier
    let signatureBytes: [UInt8]

    var versionName: String {
        switch version {
        case 0: return "v1"
        case 1: return "v2"
        case 2: return "v3"
        default: return version.map { "未知（\($0)）" } ?? "v1（缺省）"
        }
    }

    var serialHex: String { ASN1Node.hex(serialBytes) }
    var serialDecimal: String { ASN1Node.decimalString(bytes: serialBytes) ?? "" }

    var fingerprintSHA256: String {
        let digest = SHA256.hash(data: Data(der))
        return ASN1Node.hex(Array(digest))
    }

    var fingerprintSHA1: String {
        let digest = Insecure.SHA1.hash(data: Data(der))
        return ASN1Node.hex(Array(digest))
    }

    func ext(oid: String) -> X509Extension? {
        extensions.first { $0.oid == oid }
    }

    var subjectKeyIdentifier: [UInt8]? {
        ext(oid: "2.5.29.14")?.valueBytes
    }

    var authorityKeyIdentifier: [UInt8]? {
        guard let node = ext(oid: "2.5.29.35")?.node else { return nil }
        for child in node.children where child.isContextSpecific && child.tagNumber == 0 {
            return child.rawContent
        }
        return nil
    }

    var keyUsageBits: Set<Int> {
        guard let node = ext(oid: "2.5.29.15")?.node else { return [] }
        let bytes = node.bitStringBytes
        var bits: Set<Int> = []
        for (byteIndex, byte) in bytes.enumerated() {
            for bit in 0..<8 where byte & (0x80 >> UInt8(bit)) != 0 {
                bits.insert(byteIndex * 8 + bit)
            }
        }
        return bits
    }

    var keyUsageIsCritical: Bool { ext(oid: "2.5.29.15")?.critical ?? false }
    var hasKeyUsage: Bool { ext(oid: "2.5.29.15") != nil }

    var basicConstraints: (isCA: Bool, pathLen: Int?, critical: Bool)? {
        guard let ext = ext(oid: "2.5.29.19") else { return nil }
        let node = ext.node
        var isCA = false
        var pathLen: Int?
        if let seq = node {
            for child in seq.children {
                if child.tagNumber == 0x01 {
                    isCA = child.booleanValue ?? false
                } else if child.tagNumber == 0x02 {
                    pathLen = child.integerValue
                }
            }
        }
        return (isCA, pathLen, ext.critical)
    }

    var extendedKeyUsageOIDs: [String] {
        guard let node = ext(oid: "2.5.29.37")?.node else { return [] }
        return node.children.compactMap { $0.oidValue }
    }

    var subjectAltNames: [GeneralNameValue] {
        guard let node = ext(oid: "2.5.29.17")?.node else { return [] }
        return ExtensionDecoder.generalNames(node)
    }

    var crlDistributionURIs: [String] {
        guard let node = ext(oid: "2.5.29.31")?.node else { return [] }
        return ExtensionDecoder.crlDistributionURIs(node)
    }

    var authorityInfoAccess: [(method: String, methodOID: String, uri: String)] {
        guard let node = ext(oid: "1.3.6.1.5.5.7.1.1")?.node else { return [] }
        return ExtensionDecoder.accessDescriptions(node).compactMap { entry in
            guard let uri = entry.location?.value else { return nil }
            return (entry.methodName, entry.methodOID, uri)
        }
    }

    var isSelfSignedStructural: Bool {
        subject.encodedString == issuer.encodedString
    }

    var isCA: Bool {
        if let basic = basicConstraints, basic.isCA { return true }
        return keyUsageBits.contains(5)
    }

    static func parse(der: [UInt8]) throws -> X509Certificate {
        let roots = try ASN1Parser.parse(der)
        guard let root = roots.first, root.isUniversal, root.tagNumber == 0x10 else {
            throw CertError.notCertificate
        }
        guard root.children.count == 3 else { throw CertError.notCertificate }
        let tbs = root.children[0]
        guard tbs.isUniversal, tbs.tagNumber == 0x10, tbs.children.count >= 6 else {
            throw CertError.notCertificate
        }

        // 严格校验：tbs 第 3 项必须是含两个时间值的 SEQUENCE，否则可能是 CRL
        var cursor = 0
        var version: Int?
        if let first = tbs.child(0), first.isContextSpecific, first.tagNumber == 0 {
            version = first.child(0)?.integerValue
            cursor = 1
        }
        guard let serialNode = tbs.child(cursor), serialNode.isUniversal, serialNode.tagNumber == 0x02 else {
            throw CertError.notCertificate
        }
        cursor += 1
        guard let signatureNode = tbs.child(cursor), signatureNode.isUniversal, signatureNode.tagNumber == 0x10 else {
            throw CertError.notCertificate
        }
        cursor += 1
        guard let issuerNode = tbs.child(cursor), issuerNode.isUniversal, issuerNode.tagNumber == 0x10 else {
            throw CertError.notCertificate
        }
        cursor += 1
        guard let validityNode = tbs.child(cursor), validityNode.isUniversal, validityNode.tagNumber == 0x10,
              validityNode.children.count == 2,
              validityNode.children[0].tagNumber == 0x17 || validityNode.children[0].tagNumber == 0x18 else {
            throw CertError.notCertificate
        }
        cursor += 1
        guard let subjectNode = tbs.child(cursor), subjectNode.isUniversal, subjectNode.tagNumber == 0x10 else {
            throw CertError.notCertificate
        }
        cursor += 1
        guard let publicKeyNode = tbs.child(cursor), publicKeyNode.isUniversal, publicKeyNode.tagNumber == 0x10 else {
            throw CertError.notCertificate
        }
        cursor += 1

        var hasIssuerUID = false
        var hasSubjectUID = false
        var extensionNodes: [ASN1Node] = []
        while let node = tbs.child(cursor) {
            if node.isContextSpecific && node.tagNumber == 1 {
                hasIssuerUID = true
            } else if node.isContextSpecific && node.tagNumber == 2 {
                hasSubjectUID = true
            } else if node.isContextSpecific && node.tagNumber == 3 {
                extensionNodes = node.child(0)?.children ?? []
            }
            cursor += 1
        }

        let signatureValueNode = root.children[2]
        guard signatureValueNode.isUniversal, signatureValueNode.tagNumber == 0x03 else {
            throw CertError.notCertificate
        }

        let extensionsSequence = ASN1Node(
            tagClass: 0,
            tagNumber: 0x10,
            constructed: true,
            startOffset: 0,
            headerLength: 0,
            contentLength: 0,
            contentOffset: 0,
            rawContent: [],
            children: extensionNodes
        )

        return X509Certificate(
            der: der,
            version: version,
            serialBytes: serialNode.integerBytes ?? serialNode.rawContent,
            tbsSignature: AlgorithmIdentifier.parse(signatureNode),
            issuer: DistinguishedName.parse(issuerNode),
            notBefore: TimeFormat.parse(validityNode.children[0]),
            notAfter: TimeFormat.parse(validityNode.children[1]),
            subject: DistinguishedName.parse(subjectNode),
            spki: SubjectPublicKeyInfo.parse(publicKeyNode),
            hasIssuerUID: hasIssuerUID,
            hasSubjectUID: hasSubjectUID,
            extensions: X509Extension.parseList(extensionsSequence),
            signatureAlgorithm: AlgorithmIdentifier.parse(root.children[1]),
            signatureBytes: signatureValueNode.bitStringBytes
        )
    }
}

// MARK: - CRL

struct RevokedCertificateEntry {
    let serialBytes: [UInt8]
    let revocationDate: TimeValue
    let extensions: [X509Extension]

    var serialHex: String { ASN1Node.hex(serialBytes) }
    var serialDecimal: String { ASN1Node.decimalString(bytes: serialBytes) ?? "" }

    var reasonCode: Int? {
        guard let ext = extensions.first(where: { $0.oid == "2.5.29.21" }), let node = ext.node else { return nil }
        return node.integerValue
    }

    var reasonText: String? {
        guard let code = reasonCode else { return nil }
        return OIDTable.revocationReasons[code] ?? "原因码 \(code)"
    }
}

struct X509CRL {
    let der: [UInt8]
    let version: Int?
    let tbsSignature: AlgorithmIdentifier
    let issuer: DistinguishedName
    let thisUpdate: TimeValue
    let nextUpdate: TimeValue?
    let revokedEntries: [RevokedCertificateEntry]
    let extensions: [X509Extension]
    let signatureAlgorithm: AlgorithmIdentifier
    let signatureBytes: [UInt8]

    var versionName: String {
        switch version {
        case nil: return "v1（缺省）"
        case 1: return "v2"
        default: return version.map { "未知（\($0)）" } ?? "v1（缺省）"
        }
    }

    var fingerprintSHA256: String {
        ASN1Node.hex(Array(SHA256.hash(data: Data(der))))
    }

    var crlNumber: String? {
        guard let ext = extensions.first(where: { $0.oid == "2.5.29.20" }), let node = ext.node,
              let bytes = node.integerBytes else { return nil }
        return ASN1Node.decimalString(bytes: bytes)
    }

    static func parse(der: [UInt8]) throws -> X509CRL {
        let roots = try ASN1Parser.parse(der)
        guard let root = roots.first, root.isUniversal, root.tagNumber == 0x10,
              root.children.count == 3 else {
            throw CertError.notCRL
        }
        let tbs = root.children[0]
        guard tbs.isUniversal, tbs.tagNumber == 0x10, tbs.children.count >= 3 else {
            throw CertError.notCRL
        }

        var cursor = 0
        var version: Int?
        if let first = tbs.child(0), first.isUniversal, first.tagNumber == 0x02 {
            version = first.integerValue
            cursor = 1
        }
        guard let signatureNode = tbs.child(cursor), signatureNode.isUniversal, signatureNode.tagNumber == 0x10 else {
            throw CertError.notCRL
        }
        cursor += 1
        guard let issuerNode = tbs.child(cursor), issuerNode.isUniversal, issuerNode.tagNumber == 0x10 else {
            throw CertError.notCRL
        }
        cursor += 1
        // thisUpdate
        guard let thisUpdateNode = tbs.child(cursor),
              thisUpdateNode.tagNumber == 0x17 || thisUpdateNode.tagNumber == 0x18 else {
            throw CertError.notCRL
        }
        cursor += 1
        var nextUpdateNode: ASN1Node?
        if let node = tbs.child(cursor), node.tagNumber == 0x17 || node.tagNumber == 0x18 {
            nextUpdateNode = node
            cursor += 1
        }
        var revokedEntries: [RevokedCertificateEntry] = []
        if let node = tbs.child(cursor), node.isUniversal, node.tagNumber == 0x10 {
            for entry in node.children {
                guard entry.children.count >= 2 else { continue }
                let serial = entry.children[0].integerBytes ?? entry.children[0].rawContent
                let date = TimeFormat.parse(entry.children[1])
                var entryExtensions: [X509Extension] = []
                if entry.children.count >= 3 {
                    entryExtensions = X509Extension.parseList(entry.children[2])
                }
                revokedEntries.append(RevokedCertificateEntry(
                    serialBytes: serial,
                    revocationDate: date,
                    extensions: entryExtensions
                ))
            }
            cursor += 1
        }
        var extensionNodes: [ASN1Node] = []
        if let node = tbs.child(cursor), node.isContextSpecific, node.tagNumber == 0 {
            extensionNodes = node.child(0)?.children ?? []
        }

        let signatureValueNode = root.children[2]
        guard signatureValueNode.isUniversal, signatureValueNode.tagNumber == 0x03 else {
            throw CertError.notCRL
        }

        let extensionSequence = ASN1Node(
            tagClass: 0,
            tagNumber: 0x10,
            constructed: true,
            startOffset: 0,
            headerLength: 0,
            contentLength: 0,
            contentOffset: 0,
            rawContent: [],
            children: extensionNodes
        )

        return X509CRL(
            der: der,
            version: version,
            tbsSignature: AlgorithmIdentifier.parse(signatureNode),
            issuer: DistinguishedName.parse(issuerNode),
            thisUpdate: TimeFormat.parse(thisUpdateNode),
            nextUpdate: nextUpdateNode.map { TimeFormat.parse($0) },
            revokedEntries: revokedEntries,
            extensions: X509Extension.parseList(extensionSequence),
            signatureAlgorithm: AlgorithmIdentifier.parse(root.children[1]),
            signatureBytes: signatureValueNode.bitStringBytes
        )
    }
}

// MARK: - 扩展解码

enum ExtensionDecoder {
    static func decode(oid: String, node: ASN1Node?, raw: [UInt8]) -> [ExtensionField] {
        guard let node = node else {
            return [ExtensionField("原始内容", ASN1Node.hex(raw), mono: true)]
        }
        switch oid {
        case "2.5.29.19": return basicConstraints(node)
        case "2.5.29.15": return keyUsage(node)
        case "2.5.29.37": return extendedKeyUsage(node)
        case "2.5.29.17", "2.5.29.18": return generalNames(node).map { ExtensionField("\($0.typeName)", $0.value) }
        case "2.5.29.14": return [ExtensionField("Key Identifier", ASN1Node.hex(node.rawContent), mono: true)]
        case "2.5.29.35": return authorityKeyIdentifier(node)
        case "2.5.29.31": return crlDistributionPoints(node)
        case "1.3.6.1.5.5.7.1.1": return authorityInfoAccess(node)
        case "2.5.29.32": return certificatePolicies(node)
        case "2.5.29.16": return privateKeyUsagePeriod(node)
        case "2.5.29.20": return [ExtensionField("CRL Number", node.integerBytes.flatMap { ASN1Node.decimalString(bytes: $0) } ?? "", mono: true)]
        case "2.5.29.21": return [ExtensionField("Reason", node.integerValue.flatMap { OIDTable.revocationReasons[$0] } ?? "")]
        case "2.5.29.28": return issuingDistributionPoint(node)
        case "2.5.29.27": return [ExtensionField("Base CRL Number", node.integerBytes.flatMap { ASN1Node.decimalString(bytes: $0) } ?? "", mono: true)]
        default:
            return [ExtensionField("原始内容", ASN1Node.hex(raw), mono: true)]
        }
    }

    private static func basicConstraints(_ node: ASN1Node) -> [ExtensionField] {
        var isCA = false
        var pathLen: Int?
        for child in node.children {
            if child.tagNumber == 0x01 {
                isCA = child.booleanValue ?? false
            } else if child.tagNumber == 0x02 {
                pathLen = child.integerValue
            }
        }
        var fields = [ExtensionField("CA", isCA ? "TRUE（是 CA 证书）" : "FALSE（终端实体）")]
        if let pathLen = pathLen {
            fields.append(ExtensionField("pathLenConstraint", "\(pathLen)"))
        }
        return fields
    }

    private static func keyUsage(_ node: ASN1Node) -> [ExtensionField] {
        let bytes = node.bitStringBytes
        var setBits: [Int] = []
        for (byteIndex, byte) in bytes.enumerated() {
            for bit in 0..<8 where byte & (0x80 >> UInt8(bit)) != 0 {
                setBits.append(byteIndex * 8 + bit)
            }
        }
        let names = setBits.compactMap { index in
            OIDTable.keyUsageBits.first { $0.index == index }?.name
        }
        if names.isEmpty {
            return [ExtensionField("已置位", "无")]
        }
        return names.map { ExtensionField("已置位", $0) }
    }

    private static func extendedKeyUsage(_ node: ASN1Node) -> [ExtensionField] {
        node.children.compactMap { child in
            guard let oid = child.oidValue else { return nil }
            return ExtensionField(OIDTable.eku[oid] ?? "未知用途", oid, mono: true)
        }
    }

    static func generalNames(_ node: ASN1Node) -> [GeneralNameValue] {
        node.children.compactMap { generalName($0) }
    }

    /// 解码单个 GeneralName 节点（context-specific 标签号即类型）
    static func generalName(_ child: ASN1Node) -> GeneralNameValue? {
        guard child.isContextSpecific else { return nil }
        let typeName = OIDTable.generalNameTypes[child.tagNumber] ?? "[\(child.tagNumber)]"
        var value = ""
        switch child.tagNumber {
        case 1, 2, 6:
            value = String(bytes: child.rawContent, encoding: .utf8) ?? ASN1Node.hex(child.rawContent)
        case 7:
            value = formatIPAddress(child.rawContent)
        case 4:
            if let inner = child.child(0) {
                value = DistinguishedName.parse(inner).encodedString
            }
        case 8:
            value = ASN1Node.decodeOID(child.rawContent)
        case 0:
            if let sequence = child.parseInner()?.first, sequence.children.count >= 1 {
                let typeID = sequence.children[0].oidValue ?? ""
                value = "type-id: \(typeID)"
                if let inner = sequence.children.count > 1 ? sequence.children[1].parseInner()?.first : nil {
                    value += " / " + (inner.stringValue ?? ASN1Node.hex(inner.rawContent))
                }
            }
        default:
            value = ASN1Node.hex(child.rawContent)
        }
        return GeneralNameValue(typeName: typeName, value: value, tagNumber: child.tagNumber)
    }

    static func formatIPAddress(_ bytes: [UInt8]) -> String {
        if bytes.count == 4 {
            return bytes.map { String($0) }.joined(separator: ".")
        }
        if bytes.count == 16 {
            var groups: [String] = []
            var index = 0
            while index < 16 {
                let group = UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1])
                groups.append(String(format: "%x", group))
                index += 2
            }
            return groups.joined(separator: ":")
        }
        return ASN1Node.hex(bytes)
    }

    private static func authorityKeyIdentifier(_ node: ASN1Node) -> [ExtensionField] {
        var fields: [ExtensionField] = []
        for child in node.children {
            switch child.tagNumber {
            case 0:
                fields.append(ExtensionField("Key Identifier", ASN1Node.hex(child.rawContent), mono: true))
            case 1:
                let names = generalNames(child)
                fields.append(ExtensionField("Authority Cert Issuer", names.map { "\($0.typeName)：\($0.value)" }.joined(separator: "；")))
            case 2:
                let serial = child.integerBytes ?? child.rawContent
                fields.append(ExtensionField("Authority Cert Serial", ASN1Node.hex(serial), mono: true))
            default:
                break
            }
        }
        return fields
    }

    static func crlDistributionURIs(_ node: ASN1Node) -> [String] {
        var uris: [String] = []
        for point in node.children where point.tagNumber == 0x10 {
            for field in point.children where field.isContextSpecific && field.tagNumber == 0 {
                guard let name = field.child(0) else { continue }
                for generalName in name.children where generalName.isContextSpecific {
                    if let uri = String(bytes: generalName.rawContent, encoding: .utf8) {
                        uris.append(uri)
                    }
                }
            }
        }
        return uris
    }

    private static func crlDistributionPoints(_ node: ASN1Node) -> [ExtensionField] {
        var fields: [ExtensionField] = []
        for point in node.children where point.tagNumber == 0x10 {
            for field in point.children {
                if field.isContextSpecific && field.tagNumber == 0 {
                    guard let name = field.child(0) else { continue }
                    let names = generalNames(name)
                    for generalName in names {
                        fields.append(ExtensionField("分发点（\(generalName.typeName)）", generalName.value))
                    }
                } else if field.isContextSpecific && field.tagNumber == 1 {
                    fields.append(ExtensionField("Reasons", reasonFlags(field.rawContent)))
                } else if field.isContextSpecific && field.tagNumber == 2 {
                    let names = generalNames(field)
                    fields.append(ExtensionField("CRL Issuer", names.map { "\($0.typeName)：\($0.value)" }.joined(separator: "；")))
                }
            }
        }
        if fields.isEmpty {
            fields.append(ExtensionField("分发点", "（无）"))
        }
        return fields
    }

    private static func reasonFlags(_ bytes: [UInt8]) -> String {
        let names = ["unused", "keyCompromise", "cACompromise", "affiliationChanged",
                     "superseded", "cessationOfOperation", "certificateHold", "privilegeWithdrawn"]
        var result: [String] = []
        for (byteIndex, byte) in bytes.enumerated() {
            for bit in 0..<8 where byte & (0x80 >> UInt8(bit)) != 0 {
                let index = byteIndex * 8 + bit
                result.append(index < names.count ? names[index] : "bit\(index)")
            }
        }
        return result.isEmpty ? "（无）" : result.joined(separator: ", ")
    }

    struct AccessDescription {
        let methodOID: String
        let methodName: String
        let location: GeneralNameValue?
    }

    static func accessDescriptions(_ node: ASN1Node) -> [AccessDescription] {
        node.children.compactMap { child in
            guard child.children.count >= 2 else { return nil }
            let oid = child.children[0].oidValue ?? ""
            let location = generalName(child.children[1]) ?? generalNames(child.children[1]).first
            return AccessDescription(
                methodOID: oid,
                methodName: OIDTable.accessMethods[oid] ?? oid,
                location: location
            )
        }
    }

    private static func authorityInfoAccess(_ node: ASN1Node) -> [ExtensionField] {
        accessDescriptions(node).map { entry in
            ExtensionField(entry.methodName, entry.location?.value ?? "")
        }
    }

    private static func certificatePolicies(_ node: ASN1Node) -> [ExtensionField] {
        node.children.compactMap { policy in
            guard let oid = policy.children.first?.oidValue else { return nil }
            var text = oid
            if policy.children.count > 1 {
                var qualifiers: [String] = []
                for qualifier in policy.children[1].children {
                    guard qualifier.children.count >= 1 else { continue }
                    let qualifierOID = qualifier.children[0].oidValue ?? ""
                    if qualifier.children.count > 1 {
                        let valueNode = qualifier.children[1]
                        let value = valueNode.stringValue ?? ASN1Node.hex(valueNode.rawContent)
                        qualifiers.append("\(OIDTable.policyQualifiers[qualifierOID] ?? qualifierOID)：\(value)")
                    }
                }
                if !qualifiers.isEmpty {
                    text += "（" + qualifiers.joined(separator: "；") + "）"
                }
            }
            return ExtensionField("策略", text)
        }
    }

    private static func privateKeyUsagePeriod(_ node: ASN1Node) -> [ExtensionField] {
        var fields: [ExtensionField] = []
        for child in node.children {
            guard let text = String(bytes: child.rawContent, encoding: .utf8) else { continue }
            if child.tagNumber == 0 {
                fields.append(ExtensionField("Not Before", text))
            } else if child.tagNumber == 1 {
                fields.append(ExtensionField("Not After", text))
            }
        }
        return fields
    }

    private static func issuingDistributionPoint(_ node: ASN1Node) -> [ExtensionField] {
        var fields: [ExtensionField] = []
        for child in node.children {
            if child.tagNumber == 0x01 {
                fields.append(ExtensionField("仅包含用户证书", (child.booleanValue ?? false) ? "TRUE" : "FALSE"))
            } else if child.tagNumber == 0x02 {
                fields.append(ExtensionField("仅包含 CA 证书", (child.booleanValue ?? false) ? "TRUE" : "FALSE"))
            } else if child.tagNumber == 0x03 {
                fields.append(ExtensionField("仅包含原因码", reasonFlags(child.rawContent)))
            } else if child.tagNumber == 0x04 {
                fields.append(ExtensionField("间接 CRL", (child.booleanValue ?? false) ? "TRUE" : "FALSE"))
            } else if child.tagNumber == 0x05 {
                fields.append(ExtensionField("仅包含属性证书", (child.booleanValue ?? false) ? "TRUE" : "FALSE"))
            } else if child.isContextSpecific && child.tagNumber == 0 {
                if let name = child.child(0) {
                    let names = generalNames(name)
                    for generalName in names {
                        fields.append(ExtensionField("分发点（\(generalName.typeName)）", generalName.value))
                    }
                }
            }
        }
        if fields.isEmpty {
            fields.append(ExtensionField("内容", ASN1Node.hex(node.rawContent), mono: true))
        }
        return fields
    }
}
