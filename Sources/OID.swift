import Foundation

/// OID 名称表：覆盖证书查看常用的算法、属性、扩展、曲线等
enum OIDTable {
    static let attributes: [String: String] = [
        "2.5.4.3": "CN",
        "2.5.4.4": "SN（姓）",
        "2.5.4.5": "serialNumber",
        "2.5.4.6": "C",
        "2.5.4.7": "L",
        "2.5.4.8": "ST",
        "2.5.4.9": "street",
        "2.5.4.10": "O",
        "2.5.4.11": "OU",
        "2.5.4.12": "title",
        "2.5.4.13": "description",
        "2.5.4.15": "businessCategory",
        "2.5.4.17": "postalCode",
        "2.5.4.20": "telephoneNumber",
        "2.5.4.41": "name",
        "2.5.4.42": "GN（名）",
        "2.5.4.43": "initials",
        "2.5.4.44": "generationQualifier",
        "2.5.4.46": "dnQualifier",
        "2.5.4.65": "pseudonym",
        "2.5.4.97": "organizationIdentifier",
        "1.2.840.113549.1.9.1": "emailAddress",
        "0.9.2342.19200300.100.1.25": "DC",
        "0.9.2342.19200300.100.1.1": "UID",
    ]

    static let algorithms: [String: String] = [
        "1.2.840.113549.1.1.1": "RSA",
        "1.2.840.113549.1.1.5": "SHA1withRSA",
        "1.2.840.113549.1.1.10": "RSASSA-PSS",
        "1.2.840.113549.1.1.11": "SHA256withRSA",
        "1.2.840.113549.1.1.12": "SHA384withRSA",
        "1.2.840.113549.1.1.13": "SHA512withRSA",
        "1.2.840.10045.2.1": "id-ecPublicKey",
        "1.2.840.10045.4.1": "ECDSA-with-SHA1",
        "1.2.840.10045.4.3.2": "ECDSA-with-SHA256",
        "1.2.840.10045.4.3.3": "ECDSA-with-SHA384",
        "1.2.840.10045.4.3.4": "ECDSA-with-SHA512",
        "1.2.840.10040.4.1": "DSA",
        "1.2.840.10040.4.3": "DSA-with-SHA1",
        "1.2.840.113549.1.3.1": "dhKeyAgreement",
        "1.2.156.10197.1.301": "SM2",
        "1.2.156.10197.1.501": "SM3withSM2",
        "1.2.156.10197.1.504": "SM2-with-SHA256",
        "1.3.101.112": "Ed25519",
        "1.3.101.113": "Ed448",
    ]

    static let curves: [String: String] = [
        "1.2.156.10197.1.301": "SM2（sm2p256v1）",
        "1.2.840.10045.3.1.1": "prime192v1（P-192）",
        "1.2.840.10045.3.1.7": "prime256v1（P-256）",
        "1.3.132.0.10": "secp256k1",
        "1.3.132.0.34": "secp384r1（P-384）",
        "1.3.132.0.35": "secp521r1（P-521）",
        "1.3.132.0.33": "secp224r1（P-224）",
    ]

    static let digest: [String: String] = [
        "1.3.14.3.2.26": "SHA-1",
        "2.16.840.1.101.3.4.2.1": "SHA-256",
        "2.16.840.1.101.3.4.2.2": "SHA-384",
        "2.16.840.1.101.3.4.2.3": "SHA-512",
        "1.2.156.10197.1.401": "SM3",
    ]

    static let extensions: [String: String] = [
        "2.5.29.9": "Subject Directory Attributes",
        "2.5.29.14": "Subject Key Identifier",
        "2.5.29.15": "Key Usage",
        "2.5.29.16": "Private Key Usage Period",
        "2.5.29.17": "Subject Alternative Name",
        "2.5.29.18": "Issuer Alternative Name",
        "2.5.29.19": "Basic Constraints",
        "2.5.29.30": "Name Constraints",
        "2.5.29.31": "CRL Distribution Points",
        "2.5.29.32": "Certificate Policies",
        "2.5.29.33": "Policy Mappings",
        "2.5.29.35": "Authority Key Identifier",
        "2.5.29.36": "Policy Constraints",
        "2.5.29.37": "Extended Key Usage",
        "2.5.29.46": "Freshest CRL",
        "2.5.29.54": "Inhibit Any Policy",
        "1.3.6.1.5.5.7.1.1": "Authority Information Access",
        "1.3.6.1.5.5.7.1.11": "Subject Information Access",
        // CRL 相关
        "2.5.29.20": "CRL Number",
        "2.5.29.21": "CRL Reason Code",
        "2.5.29.23": "Hold Instruction Code",
        "2.5.29.24": "Invalidity Date",
        "2.5.29.27": "Delta CRL Indicator",
        "2.5.29.28": "Issuing Distribution Point",
        "2.5.29.29": "Certificate Issuer",
    ]

    static let eku: [String: String] = [
        "2.5.29.37.0": "任何扩展用途（anyExtendedKeyUsage）",
        "1.3.6.1.5.5.7.3.1": "服务器身份鉴别（serverAuth）",
        "1.3.6.1.5.5.7.3.2": "客户端身份鉴别（clientAuth）",
        "1.3.6.1.5.5.7.3.3": "代码签名（codeSigning）",
        "1.3.6.1.5.5.7.3.4": "电子邮件保护（emailProtection）",
        "1.3.6.1.5.5.7.3.5": "IPSec 终端（ipsecEndSystem）",
        "1.3.6.1.5.5.7.3.6": "IPSec 隧道（ipsecTunnel）",
        "1.3.6.1.5.5.7.3.7": "IPSec 用户（ipsecUser）",
        "1.3.6.1.5.5.7.3.8": "时间戳（timeStamping）",
        "1.3.6.1.5.5.7.3.9": "OCSP 签名（OCSPSigning）",
        "1.3.6.1.4.1.311.10.3.4": "加密文件系统（EFS）",
    ]

    static let accessMethods: [String: String] = [
        "1.3.6.1.5.5.7.48.1": "OCSP",
        "1.3.6.1.5.5.7.48.2": "caIssuers（签发者证书）",
        "1.3.6.1.5.5.7.48.3": "时间戳服务",
        "1.3.6.1.5.5.7.48.5": "caRepository",
    ]

    static let policyQualifiers: [String: String] = [
        "1.3.6.1.5.5.7.2.1": "CPS URI",
        "1.3.6.1.5.5.7.2.2": "User Notice",
    ]

    static let pkcs7: [String: String] = [
        "1.2.840.113549.1.7.1": "data",
        "1.2.840.113549.1.7.2": "signedData",
        "1.2.840.113549.1.7.3": "envelopedData",
        "1.2.840.113549.1.7.6": "encryptedData",
        "1.2.840.113549.1.12.10": "PKCS#12 PFX",
    ]

    /// keyUsage 位序（X.509 / GM/T 0015 附录 C 一致）
    static let keyUsageBits: [(index: Int, name: String)] = [
        (0, "digitalSignature（数字签名）"),
        (1, "nonRepudiation（不可否认）"),
        (2, "keyEncipherment（密钥加密）"),
        (3, "dataEncipherment（数据加密）"),
        (4, "keyAgreement（密钥协商）"),
        (5, "keyCertSign（证书签名）"),
        (6, "cRLSign（CRL 签名）"),
        (7, "encipherOnly（仅加密）"),
        (8, "decipherOnly（仅解密）"),
    ]

    /// 通用名称类型（GeneralName 的 context 标签号）
    static let generalNameTypes: [UInt32: String] = [
        0: "otherName",
        1: "rfc822Name（邮箱）",
        2: "dNSName",
        3: "x400Address",
        4: "directoryName",
        5: "ediPartyName",
        6: "URI",
        7: "IP 地址",
        8: "registeredID",
    ]

    /// 吊销原因
    static let revocationReasons: [Int: String] = [
        0: "未指定（unspecified）",
        1: "密钥泄露（keyCompromise）",
        2: "CA 密钥泄露（cACompromise）",
        3: "隶属关系变更（affiliationChanged）",
        4: "被取代（superseded）",
        5: "停止使用（cessationOfOperation）",
        6: "证书挂起（certificateHold）",
        8: "解除挂起（removeFromCRL）",
        9: "权限撤销（privilegeWithdrawn）",
        10: "AA 密钥泄露（aACompromise）",
    ]

    /// 查询 OID 的友好名称，未知时返回 nil
    static func name(for oid: String, in table: [String: String]) -> String? {
        table[oid]
    }

    /// 在所有表中查找
    static func anyName(for oid: String) -> String? {
        if let name = attributes[oid] { return name }
        if let name = algorithms[oid] { return name }
        if let name = curves[oid] { return name }
        if let name = extensions[oid] { return name }
        if let name = eku[oid] { return name }
        if let name = accessMethods[oid] { return name }
        if let name = digest[oid] { return name }
        if let name = pkcs7[oid] { return name }
        return nil
    }

    /// 签名算法所要求的签名值结构：SM2/ECDSA 为 DER SEQUENCE{r,s}，RSA 为原始字节
    static func signatureValueStyle(oid: String) -> SignatureValueStyle {
        switch oid {
        case "1.2.156.10197.1.501", "1.2.156.10197.1.504",
             "1.2.840.10045.4.1", "1.2.840.10045.4.3.2",
             "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4":
            return .ecdsaLike
        default:
            return .raw
        }
    }
}

enum SignatureValueStyle {
    case ecdsaLike
    case raw
}
