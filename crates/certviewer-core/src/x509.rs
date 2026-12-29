use crate::{Document, DocumentKind, digest_hex, hex, oid, preview_hex};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use std::collections::HashSet;
use time::{UtcOffset, format_description::well_known::Rfc3339};
use x509_parser::{
    certificate::X509Certificate,
    extensions::{
        DistributionPointName, ExtendedKeyUsage, GeneralName, ParsedExtension, X509Extension,
    },
    revocation_list::CertificateRevocationList,
    time::ASN1Time,
    x509::{AlgorithmIdentifier, SubjectPublicKeyInfo, X509Name},
};

pub(crate) const SM2_CURVE: &str = "1.2.156.10197.1.301";
const MAX_REVOCATIONS_PREVIEW: usize = 1000;
const USAGE_NAMES: [&str; 9] = [
    "digitalSignature",
    "contentCommitment",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
];

#[derive(Serialize)]
pub struct NameAttribute {
    pub oid: String,
    pub name: String,
    pub value: String,
    pub tag: u32,
}

#[derive(Serialize)]
pub struct Algorithm {
    pub oid: String,
    pub name: String,
    pub parameters: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKey {
    pub algorithm: Algorithm,
    pub curve: Option<Algorithm>,
    pub bits: Option<usize>,
    pub fingerprint_sha256: String,
    pub bytes_hex: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Extension {
    pub oid: String,
    pub name: String,
    pub critical: bool,
    pub details: Vec<String>,
    pub der_hex: String,
}

#[derive(Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub enum CertificateRole {
    Ca,
    Signature,
    Encryption,
    DualUse,
    Unspecified,
}

#[derive(Serialize)]
pub struct Revocation {
    pub serial: String,
    pub date: String,
    pub reason: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckStatus {
    Pass,
    Fail,
    NotApplicable,
}

#[derive(Serialize)]
pub struct Check {
    pub title: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub reference: &'static str,
}

pub fn certificate(source: &str, index: usize, cert: X509Certificate<'_>) -> Document {
    let tbs = &cert.tbs_certificate;
    let data = cert.as_raw();
    let usages = tbs
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::KeyUsage(usage) => Some(usage.flags),
            _ => None,
        })
        .unwrap_or(0);
    Document {
        kind: DocumentKind::Certificate,
        source: source.into(),
        index,
        version: tbs.version.0.saturating_add(1),
        serial: Some(hex(tbs.raw_serial(), "")),
        issuer: distinguished_name(&tbs.issuer),
        subject: Some(distinguished_name(&tbs.subject)),
        valid_from: date(tbs.validity.not_before),
        valid_until: Some(date(tbs.validity.not_after)),
        signature_algorithm: algorithm(&cert.signature_algorithm),
        tbs_signature_algorithm: algorithm(&tbs.signature),
        signature_hex: preview_hex(&cert.signature_value.data, 512),
        public_key: Some(public_key(&tbs.subject_pki)),
        role: Some(certificate_role(tbs.is_ca(), usages)),
        key_usage: key_usage(usages),
        extensions: tbs.extensions().iter().map(extension).collect(),
        checks: certificate_checks(&cert),
        revoked_count: 0,
        revocations: Vec::new(),
        fingerprint_sha256: digest_hex(data),
        der_base64: STANDARD.encode(data),
    }
}

pub fn crl(source: &str, index: usize, crl: CertificateRevocationList<'_>) -> Document {
    let data = crl.as_raw();
    let revoked_count = crl.iter_revoked_certificates().count();
    let revocations = crl
        .iter_revoked_certificates()
        .take(MAX_REVOCATIONS_PREVIEW)
        .map(|item| Revocation {
            serial: hex(item.raw_serial(), ""),
            date: date(item.revocation_date),
            reason: item.reason_code().map(|(_, reason)| reason.to_string()),
        })
        .collect();
    let checks = vec![
        check(
            "内外签名算法标识一致",
            crl.signature_algorithm == crl.tbs_cert_list.signature,
            "比较 AlgorithmIdentifier 的算法和参数",
            "RFC 5280 §5.1.1.2",
        ),
        check(
            "CRL 更新时间顺序",
            crl.next_update()
                .is_some_and(|time| time.to_datetime() >= crl.last_update().to_datetime()),
            "该规则要求存在 nextUpdate，且它不早于 thisUpdate",
            "RFC 5280 §5.1.2.5",
        ),
    ];
    Document {
        kind: DocumentKind::Crl,
        source: source.into(),
        index,
        version: crl
            .version()
            .map_or(1, |version| version.0.saturating_add(1)),
        serial: crl.crl_number().map(|number| number.to_string()),
        issuer: distinguished_name(crl.issuer()),
        subject: None,
        valid_from: date(crl.last_update()),
        valid_until: crl.next_update().map(date),
        signature_algorithm: algorithm(&crl.signature_algorithm),
        tbs_signature_algorithm: algorithm(&crl.tbs_cert_list.signature),
        signature_hex: preview_hex(&crl.signature_value.data, 512),
        public_key: None,
        role: None,
        key_usage: Vec::new(),
        extensions: crl.extensions().iter().map(extension).collect(),
        checks,
        revoked_count,
        revocations,
        fingerprint_sha256: digest_hex(data),
        der_base64: STANDARD.encode(data),
    }
}

fn certificate_checks(cert: &X509Certificate<'_>) -> Vec<Check> {
    let tbs = &cert.tbs_certificate;
    let serial = tbs.raw_serial();
    let mut extension_oids = HashSet::new();
    let unique_extensions = tbs
        .extensions()
        .iter()
        .all(|ext| extension_oids.insert(&ext.oid));
    let subject = if tbs.subject.iter().next().is_none() {
        let critical_san = tbs.extensions().iter().any(|ext| ext.critical
            && matches!(ext.parsed_extension(), ParsedExtension::SubjectAlternativeName(san) if !san.general_names.is_empty()));
        check(
            "空主体的 Subject Alternative Name",
            critical_san,
            "主体为空时，SAN 必须存在、非空并标记为关键扩展",
            "RFC 5280 §4.1.2.6、§4.2.1.6",
        )
    } else {
        Check {
            title: "空主体的 Subject Alternative Name",
            status: CheckStatus::NotApplicable,
            detail: "主体 DN 非空".into(),
            reference: "RFC 5280 §4.1.2.6、§4.2.1.6",
        }
    };
    vec![
        check(
            "序列号是正整数且不超过 20 字节",
            serial.first().is_some_and(|byte| byte & 0x80 == 0)
                && serial.iter().any(|&byte| byte != 0)
                && serial.len() <= 20,
            format!(
                "实际长度 {} 字节，值为 0x{}",
                serial.len(),
                preview_hex(serial, 20)
            ),
            "RFC 5280 §4.1.2.2",
        ),
        check(
            "内外签名算法标识一致",
            cert.signature_algorithm == tbs.signature,
            "比较 AlgorithmIdentifier 的算法和参数",
            "RFC 5280 §4.1.1.2",
        ),
        check(
            "颁发者 DN 非空",
            tbs.issuer.iter().next().is_some(),
            "检查颁发者 RDN 序列",
            "RFC 5280 §4.1.2.4",
        ),
        check(
            "有效期起止顺序",
            tbs.validity.not_before.to_datetime() <= tbs.validity.not_after.to_datetime(),
            "比较 notBefore 和 notAfter",
            "RFC 5280 §4.1.2.5",
        ),
        subject,
        check(
            "扩展 OID 不重复",
            unique_extensions,
            "检查证书扩展序列中的 OID",
            "RFC 5280 §4.2",
        ),
        check(
            "包含扩展时使用 v3",
            tbs.extensions().is_empty() || tbs.version.0 == 2,
            format!(
                "版本 v{}，扩展 {} 项",
                tbs.version.0.saturating_add(1),
                tbs.extensions().len()
            ),
            "RFC 5280 §4.1.2.9",
        ),
    ]
}

fn check(
    title: &'static str,
    passes: bool,
    detail: impl Into<String>,
    reference: &'static str,
) -> Check {
    Check {
        title,
        status: if passes {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        detail: detail.into(),
        reference,
    }
}

fn date(value: ASN1Time) -> String {
    let utc = value.to_datetime().to_offset(UtcOffset::UTC);
    utc.format(&Rfc3339).unwrap_or_else(|_| utc.to_string())
}

fn distinguished_name(name: &X509Name<'_>) -> Vec<Vec<NameAttribute>> {
    name.iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(|attribute| {
                    let oid = attribute.attr_type().to_id_string();
                    let tag = attribute.attr_value().tag().0;
                    let bytes = attribute.as_slice();
                    let value = if tag == 30 && bytes.len().is_multiple_of(2) {
                        let units: Vec<u16> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .copied()
                            .map(u16::from_be_bytes)
                            .collect();
                        String::from_utf16(&units)
                            .unwrap_or_else(|_| format!("#{}", preview_hex(bytes, 128)))
                    } else {
                        attribute
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|_| format!("#{}", preview_hex(bytes, 128)))
                    };
                    NameAttribute {
                        name: oid::attribute(&oid).into(),
                        oid,
                        value,
                        tag,
                    }
                })
                .collect()
        })
        .collect()
}

fn algorithm(identifier: &AlgorithmIdentifier<'_>) -> Algorithm {
    let oid = identifier.algorithm.to_id_string();
    let parameters = identifier
        .parameters
        .as_ref()
        .map(|value| match value.tag().0 {
            5 if value.data.is_empty() => "NULL".into(),
            6 => value
                .as_oid()
                .map(|oid| oid.to_id_string())
                .unwrap_or_else(|_| preview_hex(value.data, 160)),
            _ => preview_hex(value.data, 160),
        });
    Algorithm {
        name: oid::algorithm(&oid).into(),
        oid,
        parameters,
    }
}

fn public_key(spki: &SubjectPublicKeyInfo<'_>) -> PublicKey {
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|value| value.as_oid().ok())
        .map(|value| {
            let oid = value.to_id_string();
            Algorithm {
                name: oid::algorithm(&oid).into(),
                oid,
                parameters: None,
            }
        });
    let mut algorithm = algorithm(&spki.algorithm);
    let mut bits = spki
        .parsed()
        .ok()
        .map(|key| key.key_size())
        .filter(|size| *size > 0);
    if curve.as_ref().is_some_and(|curve| curve.oid == SM2_CURVE) || algorithm.oid == SM2_CURVE {
        algorithm.name = "SM2".into();
        bits = Some(256);
    }
    PublicKey {
        algorithm,
        curve,
        bits,
        fingerprint_sha256: digest_hex(spki.raw),
        bytes_hex: preview_hex(&spki.subject_public_key.data, 512),
    }
}

fn certificate_role(is_ca: bool, usages: u16) -> CertificateRole {
    if is_ca {
        return CertificateRole::Ca;
    }
    match (usages & 0b00011 != 0, usages & 0b11100 != 0) {
        (true, true) => CertificateRole::DualUse,
        (true, false) => CertificateRole::Signature,
        (false, true) => CertificateRole::Encryption,
        (false, false) => CertificateRole::Unspecified,
    }
}

fn key_usage(flags: u16) -> Vec<String> {
    USAGE_NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| flags & (1 << bit) != 0)
        .map(|(_, label)| (*label).into())
        .collect()
}

fn extension(ext: &X509Extension<'_>) -> Extension {
    let oid = ext.oid.to_id_string();
    let details = match ext.parsed_extension() {
        ParsedExtension::BasicConstraints(value) => vec![
            format!("CA: {}", value.ca),
            format!(
                "pathLenConstraint: {}",
                value
                    .path_len_constraint
                    .map_or_else(|| "无".into(), |value| value.to_string())
            ),
        ],
        ParsedExtension::KeyUsage(value) => key_usage(value.flags),
        ParsedExtension::ExtendedKeyUsage(value) => extended_key_usage(value),
        ParsedExtension::AuthorityKeyIdentifier(value) => {
            let mut lines = Vec::new();
            if let Some(key) = &value.key_identifier {
                lines.push(format!("keyIdentifier: {}", hex(key.0, ":")));
            }
            if let Some(issuer) = &value.authority_cert_issuer {
                lines.extend(issuer.iter().map(|name| format!("issuer: {name}")));
            }
            if let Some(serial) = value.authority_cert_serial {
                lines.push(format!("serial: {}", hex(serial, "")));
            }
            lines
        }
        ParsedExtension::SubjectKeyIdentifier(value) => vec![hex(value.0, ":")],
        ParsedExtension::SubjectAlternativeName(value) => value
            .general_names
            .iter()
            .map(GeneralName::to_string)
            .collect(),
        ParsedExtension::IssuerAlternativeName(value) => value
            .general_names
            .iter()
            .map(GeneralName::to_string)
            .collect(),
        ParsedExtension::AuthorityInfoAccess(value) => value
            .iter()
            .map(|item| format!("{}: {}", item.access_method, item.access_location))
            .collect(),
        ParsedExtension::CertificatePolicies(value) => value
            .iter()
            .map(|item| item.policy_id.to_id_string())
            .collect(),
        ParsedExtension::CRLDistributionPoints(value) => value
            .points
            .iter()
            .flat_map(|point| match &point.distribution_point {
                Some(DistributionPointName::FullName(names)) => {
                    names.iter().map(GeneralName::to_string).collect()
                }
                Some(DistributionPointName::NameRelativeToCRLIssuer(_)) => {
                    vec!["相对于 CRL 颁发者的名称".into()]
                }
                None => Vec::new(),
            })
            .collect(),
        ParsedExtension::CRLNumber(value) => vec![value.to_string()],
        ParsedExtension::ParseError { .. } => vec!["扩展内容解码失败".into()],
        _ => Vec::new(),
    };
    Extension {
        name: oid::extension(&oid).into(),
        oid,
        critical: ext.critical,
        details,
        der_hex: preview_hex(ext.value, 768),
    }
}

fn extended_key_usage(value: &ExtendedKeyUsage<'_>) -> Vec<String> {
    [
        (value.any, "anyExtendedKeyUsage"),
        (value.server_auth, "serverAuth"),
        (value.client_auth, "clientAuth"),
        (value.code_signing, "codeSigning"),
        (value.email_protection, "emailProtection"),
        (value.time_stamping, "timeStamping"),
        (value.ocsp_signing, "OCSPSigning"),
    ]
    .into_iter()
    .filter(|(enabled, _)| *enabled)
    .map(|(_, name)| name.into())
    .chain(value.other.iter().map(|oid| oid.to_id_string()))
    .collect()
}
