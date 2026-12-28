mod der;
mod oid;
pub mod timestamp;
mod x509;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub use der::Node;
pub use x509::{
    Algorithm, CertificateRole, Check, CheckStatus, Extension, NameAttribute, PublicKey, Revocation,
};

pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_OBJECTS: usize = 512;
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DocumentKind {
    Certificate,
    Crl,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Document {
    pub kind: DocumentKind,
    pub source: String,
    pub index: usize,
    pub version: u32,
    pub issuer: Vec<Vec<NameAttribute>>,
    pub subject: Option<Vec<Vec<NameAttribute>>>,
    pub serial: Option<String>,
    pub valid_from: String,
    pub valid_until: Option<String>,
    pub signature_algorithm: Algorithm,
    pub tbs_signature_algorithm: Algorithm,
    pub signature_hex: String,
    pub public_key: Option<PublicKey>,
    pub role: Option<CertificateRole>,
    pub key_usage: Vec<String>,
    pub extensions: Vec<Extension>,
    pub checks: Vec<Check>,
    pub revoked_count: usize,
    pub revocations: Vec<Revocation>,
    pub fingerprint_sha256: String,
    pub der_base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportIssue {
    pub source: String,
    pub index: Option<usize>,
    pub message: String,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub documents: Vec<Document>,
    pub timestamps: Vec<timestamp::Stamp>,
    pub issues: Vec<ImportIssue>,
}

impl ImportResult {
    fn issue(&mut self, source: &str, index: Option<usize>, message: impl Into<String>) {
        self.issues.push(ImportIssue {
            source: source.into(),
            index,
            message: message.into(),
        });
    }

    pub fn append(&mut self, mut other: Self) {
        self.documents.append(&mut other.documents);
        self.timestamps.append(&mut other.timestamps);
        self.issues.append(&mut other.issues);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InputType {
    Auto,
    Certificate,
    TrustedCertificate,
    Crl,
    Cms,
}

pub fn read_file(path: &Path) -> ImportResult {
    let source = path
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    let bytes = File::open(path).and_then(read_limited);
    match bytes {
        Ok(bytes) => parse_input(&bytes, &source),
        Err(error) => {
            let mut result = ImportResult::default();
            result.issue(&source, None, format!("无法读取文件：{error}"));
            result
        }
    }
}

fn read_limited(file: File) -> io::Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("请选择普通文件"));
    }
    if metadata.len() > MAX_INPUT_BYTES as u64 {
        return Err(io::Error::other("文件大小超过 16 MiB"));
    }
    let mut bytes = Vec::new();
    file.take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(io::Error::other("文件大小超过 16 MiB"));
    }
    Ok(bytes)
}

pub fn parse_text(text: &str, source: &str) -> ImportResult {
    if text.contains("-----BEGIN ") || text.len() > MAX_INPUT_BYTES {
        return parse_input(text.as_bytes(), source);
    }
    match decode_base64(text) {
        Ok(der) => parse_input(&der, source),
        Err(message) => {
            let mut result = ImportResult::default();
            result.issue(source, None, message);
            result
        }
    }
}

pub fn parse_input(bytes: &[u8], source: &str) -> ImportResult {
    let mut result = ImportResult::default();
    if bytes.len() > MAX_INPUT_BYTES {
        result.issue(source, None, "输入超过 16 MiB");
    } else if bytes.is_empty() {
        result.issue(source, None, "输入为空");
    } else if bytes.starts_with(b"%PDF-") {
        return timestamp::parse_pdf(bytes, source);
    } else if bytes[0] != 0x30
        && bytes.is_ascii()
        && let Ok(decoded) = decode_base64(std::str::from_utf8(bytes).unwrap_or_default())
        && decoded.first() == Some(&0x30)
    {
        return parse_input(&decoded, source);
    } else {
        let text = String::from_utf8_lossy(bytes);
        if text
            .lines()
            .any(|line| read_label(trim_line(line), "BEGIN").is_some())
        {
            parse_pem(&text, source, &mut result);
        } else {
            parse_object(bytes, source, None, InputType::Auto, &mut result);
        }
    }
    result
}

fn trim_line(line: &str) -> &str {
    line.trim().trim_start_matches('\u{feff}').trim()
}

fn read_label<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let rest = line
        .strip_prefix("-----")?
        .strip_prefix(marker)?
        .strip_prefix(' ')?;
    rest.strip_suffix("-----").filter(|label| !label.is_empty())
}

fn pem_type(label: &str) -> Option<InputType> {
    match label {
        "CERTIFICATE" | "X509 CERTIFICATE" => Some(InputType::Certificate),
        "TRUSTED CERTIFICATE" => Some(InputType::TrustedCertificate),
        "X509 CRL" | "CRL" => Some(InputType::Crl),
        "PKCS7" | "CMS" => Some(InputType::Cms),
        "TIMESTAMP REQUEST" | "TIMESTAMP RESPONSE" | "TIMESTAMP TOKEN" => Some(InputType::Auto),
        _ => None,
    }
}

fn parse_pem(text: &str, source: &str, result: &mut ImportResult) {
    let mut active = None;
    let mut index = 0;
    let mut base64 = String::new();
    for line in text.lines().map(trim_line) {
        if let Some(label) = read_label(line, "BEGIN") {
            if active.is_some() {
                result.issue(source, Some(index), "PEM 块缺少结束标记");
            }
            index += 1;
            if index > MAX_OBJECTS {
                result.issue(source, None, "PEM 块超过 512 个");
                return;
            }
            active = Some(label);
            base64.clear();
        } else if let Some(end) = read_label(line, "END") {
            if let Some(begin) = active.take() {
                if begin != end {
                    result.issue(source, Some(index), "PEM 开始和结束标记不一致");
                } else if let Some(kind) = pem_type(begin) {
                    match decode_base64(&base64) {
                        Ok(bytes) => parse_object(&bytes, source, Some(index), kind, result),
                        Err(error) => result.issue(source, Some(index), error),
                    }
                } else {
                    result.issue(source, Some(index), format!("不支持的 PEM 类型：{begin}"));
                }
            }
        } else if active.and_then(pem_type).is_some() {
            base64.push_str(line);
        }
    }
    if active.is_some() {
        result.issue(source, Some(index), "PEM 块缺少结束标记");
    }
}

fn parse_object(
    data: &[u8],
    source: &str,
    index: Option<usize>,
    kind: InputType,
    result: &mut ImportResult,
) {
    if result.documents.len() >= MAX_OBJECTS {
        if !result
            .issues
            .iter()
            .any(|issue| issue.message == "可导入对象超过 512 个")
        {
            result.issue(source, index, "可导入对象超过 512 个");
        }
        return;
    }
    if let Err(error) = try_parse_object(data, source, index, kind, result) {
        result.issue(source, index, error);
    }
}

fn try_parse_object(
    data: &[u8],
    source: &str,
    index: Option<usize>,
    kind: InputType,
    result: &mut ImportResult,
) -> Result<(), String> {
    if matches!(kind, InputType::Auto | InputType::Cms)
        && let Some(parsed) = timestamp::recognize(data, source)
    {
        result.append(parsed?);
        return Ok(());
    }
    let root = der::element(data, 0)?;
    if !root.is(0, 16) || !root.constructed {
        return Err("输入的 ASN.1 根节点不是 SEQUENCE".into());
    }
    if kind != InputType::TrustedCertificate && root.end != data.len() {
        return Err("DER 对象后含有额外数据".into());
    }
    let first = der::element(&data[..root.end], root.body)?;
    if kind == InputType::Cms || (kind == InputType::Auto && first.is(0, 6)) {
        return expand_signed_data(data, root, source, result);
    }
    let certificate_data = &data[..root.end];
    let index = index.unwrap_or(1);
    if kind != InputType::Crl
        && let Ok((rest, cert)) = x509_parser::parse_x509_certificate(certificate_data)
        && rest.is_empty()
    {
        result
            .documents
            .push(x509::certificate(source, index, cert));
        return Ok(());
    }
    if matches!(kind, InputType::Auto | InputType::Crl)
        && let Ok((rest, crl)) = x509_parser::parse_x509_crl(certificate_data)
        && rest.is_empty()
    {
        result.documents.push(x509::crl(source, index, crl));
        return Ok(());
    }
    Err("无法解析为 X.509 证书或 CRL".into())
}

fn expand_signed_data(
    data: &[u8],
    root: der::Element,
    source: &str,
    result: &mut ImportResult,
) -> Result<(), String> {
    let outer = der::children(data, root)?;
    let [oid, wrapper] = outer.as_slice() else {
        return Err("CMS ContentInfo 结构不完整".into());
    };
    if !oid.is(0, 6) || &data[oid.body..oid.end] != SIGNED_DATA {
        return Err("只支持 CMS SignedData 证书包".into());
    }
    let inner = der::children(data, *wrapper)?;
    if !wrapper.is(2, 0) || inner.len() != 1 || !inner[0].is(0, 16) {
        return Err("CMS SignedData 外层编码无效".into());
    }
    let fields = der::children(data, inner[0])?;
    if fields.len() < 4
        || !fields[0].is(0, 2)
        || !fields[1].is(0, 17)
        || !fields[2].is(0, 16)
        || !fields.last().is_some_and(|item| item.is(0, 17))
    {
        return Err("CMS SignedData 结构不完整".into());
    }
    let mut index = 0;
    for field in &fields[3..fields.len() - 1] {
        let kind = match (field.class, field.tag) {
            (2, 0) => InputType::Certificate,
            (2, 1) => InputType::Crl,
            _ => return Err("CMS SignedData 中有未知的集合字段".into()),
        };
        for item in der::children(data, *field)? {
            index += 1;
            if index > MAX_OBJECTS {
                return Err("CMS 包含的对象超过 512 个".into());
            }
            if item.is(0, 16) {
                parse_object(
                    &data[item.start..item.end],
                    source,
                    Some(index),
                    kind,
                    result,
                );
            } else {
                result.issue(source, Some(index), "CMS 包含暂不支持的证书或撤销信息类型");
            }
        }
    }
    if index == 0 {
        return Err("CMS 包中没有证书或 CRL".into());
    }
    Ok(())
}

pub fn asn1_tree(der_base64: &str) -> Result<Node, String> {
    if der_base64.len() > MAX_INPUT_BYTES.div_ceil(3) * 4 {
        return Err("输入超过 16 MiB".into());
    }
    let data = decode_base64(der_base64)?;
    der::tree(&data)
}

fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    let compact: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    STANDARD
        .decode(compact)
        .map_err(|_| "Base64 内容无效".into())
}

pub(crate) fn digest_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data), ":")
}

pub(crate) fn preview_hex(data: &[u8], length: usize) -> String {
    if data.len() <= length {
        hex(data, " ")
    } else {
        format!("{} …（共 {} 字节）", hex(&data[..length], " "), data.len())
    }
}

pub(crate) fn hex(data: &[u8], separator: &str) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(data.len() * (separator.len() + 2));
    for (index, byte) in data.iter().enumerate() {
        if index != 0 {
            output.push_str(separator);
        }
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}
