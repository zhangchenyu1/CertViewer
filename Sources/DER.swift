import Foundation

/// DER/BER 解析错误
enum ASN1Error: LocalizedError {
    case truncated(Int)
    case badLength(Int)
    case indefiniteLength(Int)
    case badTag(Int)

    var errorDescription: String? {
        switch self {
        case .truncated(let offset):
            return "ASN.1 数据在偏移 \(offset) 处被截断"
        case .badLength(let offset):
            return "ASN.1 长度字段在偏移 \(offset) 处非法"
        case .indefiniteLength(let offset):
            return "偏移 \(offset) 处为 BER 不定长编码，本工具仅支持 DER 定长编码"
        case .badTag(let offset):
            return "偏移 \(offset) 处标签非法"
        }
    }
}

/// 一个 ASN.1 节点，保留原始偏移与内容，便于展示 ASN.1 树和十六进制
struct ASN1Node {
    let tagClass: UInt8          // 0=universal 1=application 2=context-specific 3=private
    let tagNumber: UInt32
    let constructed: Bool
    let startOffset: Int          // 标签首字节偏移
    let headerLength: Int
    let contentLength: Int
    let contentOffset: Int
    let rawContent: [UInt8]       // 仅基本类型有内容，构造类型为空
    let children: [ASN1Node]

    var totalLength: Int { headerLength + contentLength }
    var isUniversal: Bool { tagClass == 0 }
    var isContextSpecific: Bool { tagClass == 2 }

    func child(_ index: Int) -> ASN1Node? {
        index >= 0 && index < children.count ? children[index] : nil
    }

    // MARK: - 标签名

    var tagName: String {
        if isUniversal {
            return Self.universalName(tagNumber)
        }
        let className: String
        switch tagClass {
        case 1: className = "application"
        case 2: className = "context"
        default: className = "private"
        }
        return "[\(className) \(tagNumber)]"
    }

    static func universalName(_ tag: UInt32) -> String {
        switch tag {
        case 0x01: return "BOOLEAN"
        case 0x02: return "INTEGER"
        case 0x03: return "BIT STRING"
        case 0x04: return "OCTET STRING"
        case 0x05: return "NULL"
        case 0x06: return "OBJECT IDENTIFIER"
        case 0x07: return "ObjectDescriptor"
        case 0x08: return "EXTERNAL"
        case 0x09: return "REAL"
        case 0x0A: return "ENUMERATED"
        case 0x0B: return "EMBEDDED PDV"
        case 0x0C: return "UTF8String"
        case 0x0D: return "RELATIVE-OID"
        case 0x10: return "SEQUENCE"
        case 0x11: return "SET"
        case 0x12: return "NumericString"
        case 0x13: return "PrintableString"
        case 0x14: return "TeletexString"
        case 0x15: return "VideotexString"
        case 0x16: return "IA5String"
        case 0x17: return "UTCTime"
        case 0x18: return "GeneralizedTime"
        case 0x19: return "GraphicString"
        case 0x1A: return "VisibleString"
        case 0x1B: return "GeneralString"
        case 0x1C: return "UniversalString"
        case 0x1E: return "BMPString"
        default: return "UNIVERSAL \(tag)"
        }
    }

    // MARK: - 取值

    var oidValue: String? {
        guard isUniversal, tagNumber == 0x06 else { return nil }
        return ASN1Node.decodeOID(rawContent)
    }

    /// 整数按无符号大整数处理（证书序列号、版本号等场景足够）
    var integerBytes: [UInt8]? {
        guard isUniversal, tagNumber == 0x02 || tagNumber == 0x0A else { return nil }
        var bytes = rawContent
        while bytes.count > 1 && bytes.first == 0x00 {
            bytes.removeFirst()
        }
        return bytes
    }

    var integerValue: Int? {
        guard let bytes = integerBytes, bytes.count <= 8 else { return nil }
        var value: UInt64 = 0
        for byte in bytes {
            value = (value << 8) | UInt64(byte)
        }
        if bytes.count > 0 && bytes[0] & 0x80 != 0 {
            return nil // 负数，本工具不用于此类字段
        }
        return Int(value)
    }

    var booleanValue: Bool? {
        guard isUniversal, tagNumber == 0x01 else { return nil }
        return rawContent.first.map { $0 != 0 }
    }

    var bitStringBytes: [UInt8] {
        guard isUniversal, tagNumber == 0x03 else { return rawContent }
        return Array(rawContent.dropFirst())
    }

    var bitStringUnusedBits: Int {
        guard isUniversal, tagNumber == 0x03, let first = rawContent.first else { return 0 }
        return Int(first)
    }

    var octetBytes: [UInt8] {
        guard isUniversal, tagNumber == 0x04 else { return rawContent }
        return rawContent
    }

    /// 字符串类取值（区分 UTF-8、BMP、Printable 等）
    var stringValue: String? {
        guard isUniversal else { return nil }
        switch tagNumber {
        case 0x0C, 0x13, 0x14, 0x16, 0x1A, 0x12, 0x1B:
            if let text = String(bytes: rawContent, encoding: .utf8) {
                return text
            }
            return String(bytes: rawContent, encoding: .isoLatin1)
        case 0x1E:
            return ASN1Node.decodeUTF16BE(rawContent)
        case 0x1C:
            var scalars = String.UnicodeScalarView()
            var index = 0
            while index + 3 < rawContent.count {
                let value = UInt32(rawContent[index]) << 24 | UInt32(rawContent[index + 1]) << 16
                    | UInt32(rawContent[index + 2]) << 8 | UInt32(rawContent[index + 3])
                if let scalar = Unicode.Scalar(value) {
                    scalars.append(scalar)
                }
                index += 4
            }
            return String(scalars)
        default:
            return nil
        }
    }

    /// 节点取值的简要文本，用于 ASN.1 树
    var summary: String {
        if isUniversal {
            switch tagNumber {
            case 0x01: return booleanValue == true ? "TRUE" : "FALSE"
            case 0x02, 0x0A:
                if let text = ASN1Node.decimalString(bytes: integerBytes ?? []) {
                    return text
                }
                return ASN1Node.hex(rawContent)
            case 0x03:
                let bytes = bitStringBytes
                if bytes.count <= 8 { return ASN1Node.hex(bytes) + "（\(bytes.count) 字节）" }
                return "\(bytes.count) 字节位串"
            case 0x04:
                if rawContent.count <= 32 {
                    if let text = String(bytes: rawContent, encoding: .utf8), ASN1Node.isMostlyPrintable(text) {
                        return "「\(text)」"
                    }
                    return ASN1Node.hex(rawContent)
                }
                return "\(rawContent.count) 字节"
            case 0x05: return "NULL"
            case 0x06: return oidValue ?? ""
            case 0x17, 0x18: return String(bytes: rawContent, encoding: .utf8) ?? ""
            default:
                return stringValue ?? ASN1Node.hex(rawContent)
            }
        }
        if isContextSpecific && constructed {
            return ""
        }
        return ASN1Node.hex(rawContent)
    }

    // MARK: - 编码工具

    static func hex(_ bytes: [UInt8], separator: String = ":") -> String {
        bytes.map { String(format: "%02X", $0) }.joined(separator: separator)
    }

    static func hexLower(_ bytes: [UInt8], separator: String = ":") -> String {
        bytes.map { String(format: "%02x", $0) }.joined(separator: separator)
    }

    static func isMostlyPrintable(_ text: String) -> Bool {
        guard !text.isEmpty else { return false }
        let printable = text.unicodeScalars.filter { scalar in
            scalar.value >= 0x20 && scalar.value != 0x7F
        }
        return printable.count * 10 >= text.unicodeScalars.count * 9
    }

    static func decodeUTF16BE(_ bytes: [UInt8]) -> String? {
        var units: [UInt16] = []
        var index = 0
        while index + 1 < bytes.count {
            units.append(UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1]))
            index += 2
        }
        return String(decoding: units, as: UTF16.self)
    }

    /// 把任意长度的正整数转成十进制字符串
    static func decimalString(bytes: [UInt8]) -> String? {
        guard !bytes.isEmpty else { return "0" }
        var digits: [UInt8] = []
        for byte in bytes {
            var carry = Int(byte)
            for index in digits.indices {
                let value = Int(digits[index]) * 256 + carry
                digits[index] = UInt8(value % 10)
                carry = value / 10
            }
            while carry > 0 {
                digits.append(UInt8(carry % 10))
                carry /= 10
            }
        }
        let text = String(digits.reversed().map { Character(UnicodeScalar(UInt8($0) + 48)) })
        return text.isEmpty ? "0" : text
    }

    static func decodeOID(_ bytes: [UInt8]) -> String {
        guard !bytes.isEmpty else { return "" }
        var values: [UInt64] = []
        var current: UInt64 = 0
        var inProgress = false
        for byte in bytes {
            current = (current << 7) | UInt64(byte & 0x7F)
            inProgress = true
            if byte & 0x80 == 0 {
                values.append(current)
                current = 0
                inProgress = false
            }
        }
        if inProgress {
            values.append(current)
        }
        guard let first = values.first else { return "" }
        var parts: [String] = []
        let arc1 = first >= 80 ? 2 : first / 40
        let arc2 = first - arc1 * 40
        parts.append(String(arc1))
        parts.append(String(arc2))
        for value in values.dropFirst() {
            parts.append(String(value))
        }
        return parts.joined(separator: ".")
    }

    /// 把节点内容当作新的 DER 再解析（用于 OCTET STRING 内嵌结构、BIT STRING 内的公钥）
    func parseInner() -> [ASN1Node]? {
        let bytes: [UInt8]
        if isUniversal && tagNumber == 0x04 {
            bytes = rawContent
        } else if isUniversal && tagNumber == 0x03 {
            bytes = bitStringBytes
        } else {
            bytes = rawContent
        }
        guard !bytes.isEmpty else { return nil }
        do {
            return try ASN1Parser.parse(bytes)
        } catch {
            return nil
        }
    }
}

enum ASN1Parser {
    /// 解析完整数据，返回顶层节点序列（通常只有一个）
    static func parse(_ bytes: [UInt8]) throws -> [ASN1Node] {
        var index = 0
        var nodes: [ASN1Node] = []
        while index < bytes.count {
            nodes.append(try parseNode(bytes, &index))
        }
        return nodes
    }

    private static func parseNode(_ bytes: [UInt8], _ index: inout Int) throws -> ASN1Node {
        let tagOffset = index
        guard index < bytes.count else { throw ASN1Error.truncated(tagOffset) }
        let first = bytes[index]
        index += 1

        let tagClass = first >> 6
        let constructed = (first & 0x20) != 0
        var tagNumber = UInt32(first & 0x1F)

        if tagNumber == 0x1F {
            var value: UInt32 = 0
            var finished = false
            while !finished {
                guard index < bytes.count else { throw ASN1Error.truncated(index) }
                let byte = bytes[index]
                index += 1
                value = (value << 7) | UInt32(byte & 0x7F)
                if byte & 0x80 == 0 {
                    finished = true
                }
            }
            tagNumber = value
        }

        guard index < bytes.count else { throw ASN1Error.truncated(index) }
        let lengthByte = bytes[index]
        index += 1
        var contentLength = 0
        if lengthByte & 0x80 == 0 {
            contentLength = Int(lengthByte)
        } else {
            let count = Int(lengthByte & 0x7F)
            if count == 0 {
                throw ASN1Error.indefiniteLength(tagOffset)
            }
            guard count <= 4, index + count <= bytes.count else {
                throw ASN1Error.badLength(tagOffset)
            }
            for _ in 0..<count {
                contentLength = (contentLength << 8) | Int(bytes[index])
                index += 1
            }
        }

        let contentOffset = index
        guard contentLength >= 0, contentOffset + contentLength <= bytes.count else {
            throw ASN1Error.truncated(tagOffset)
        }

        var children: [ASN1Node] = []
        var raw: [UInt8] = []
        if constructed {
            var cursor = contentOffset
            let end = contentOffset + contentLength
            while cursor < end {
                let child = try parseNode(bytes, &cursor)
                children.append(child)
            }
            if cursor != end {
                throw ASN1Error.badLength(tagOffset)
            }
        } else {
            raw = Array(bytes[contentOffset..<(contentOffset + contentLength)])
        }

        index = contentOffset + contentLength

        return ASN1Node(
            tagClass: tagClass,
            tagNumber: tagNumber,
            constructed: constructed,
            startOffset: tagOffset,
            headerLength: contentOffset - tagOffset,
            contentLength: contentLength,
            contentOffset: contentOffset,
            rawContent: raw,
            children: children
        )
    }
}

/// 生成 ASN.1 树文本
enum ASN1Tree {
    static func render(_ nodes: [ASN1Node], maxDepth: Int = 64) -> String {
        var lines: [String] = []
        for node in nodes {
            append(node, depth: 0, lines: &lines)
        }
        return lines.joined(separator: "\n")
    }

    private static func append(_ node: ASN1Node, depth: Int, lines: inout [String]) {
        let indent = String(repeating: "  ", count: depth)
        let offset = String(format: "%04X", node.startOffset)
        let tagText = String(format: "%02X", node.tagClass << 6 | (node.constructed ? 0x20 : 0) | UInt8(min(node.tagNumber, 0x1F)))
        let summary = node.summary
        let detail = summary.isEmpty ? "" : "  " + summary
        lines.append("\(indent)\(offset)  \(tagText)  \(node.tagName)  len=\(node.contentLength)\(detail)")
        if depth >= 60 { return }
        for child in node.children {
            append(child, depth: depth + 1, lines: &lines)
        }
    }
}

/// 十六进制转储
enum HexDump {
    static func render(_ bytes: [UInt8], bytesPerLine: Int = 16) -> String {
        guard !bytes.isEmpty else { return "" }
        var lines: [String] = []
        var index = 0
        while index < bytes.count {
            let end = min(index + bytesPerLine, bytes.count)
            var hexPart = ""
            for position in index..<end {
                hexPart += String(format: "%02X ", bytes[position])
                if (position - index) % 8 == 7 && position + 1 < end {
                    hexPart += " "
                }
            }
            let padding = String(repeating: " ", count: max(0, (bytesPerLine * 3 + 1) - hexPart.count))
            var ascii = ""
            for position in index..<end {
                let byte = bytes[position]
                ascii += (byte >= 0x20 && byte < 0x7F) ? String(UnicodeScalar(byte)) : "."
            }
            lines.append(String(format: "%08X  ", index) + hexPart + padding + " |" + ascii + "|")
            index = end
        }
        return lines.joined(separator: "\n")
    }
}
