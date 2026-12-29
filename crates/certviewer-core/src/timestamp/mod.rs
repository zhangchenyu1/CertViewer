//! RFC 3161 请求、响应和 CMS 令牌。解析结果、签名有效性和信任判定分别返回。
mod codec;
mod input;
mod pdf;
mod verify;

use crate::{ImportResult, MAX_INPUT_BYTES, digest_hex, hex, oid, x509};
use base64::{Engine, engine::general_purpose::STANDARD};
use codec::*;
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub use input::{Original, calculate, request};
pub(crate) use pdf::parse_pdf;
pub use verify::{Verification, verify_with};

const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const SIGNED_DATA_OID: &str = "1.2.840.113549.1.7.2";
const GM_SIGNED_DATA_OID: &str = "1.2.156.10197.6.1.4.2.2";

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Stamp {
    pub kind: &'static str,
    pub source: String,
    pub fingerprint_sha256: String,
    pub der_base64: String,
    pub status: Option<u8>,
    pub status_text: String,
    pub policy: Option<String>,
    pub nonce: Option<String>,
    pub cert_req: Option<bool>,
    pub algorithm: String,
    pub hash: String,
    pub serial: Option<String>,
    pub gen_time: Option<String>,
    pub signed_data_oid: Option<&'static str>,
    pub signature: Option<String>,
    pub signer_digest: Option<String>,
    pub certificate_ids: Vec<String>,
    pub verification: Verification,
    pub pdf: Option<pdf::Binding>,
}

// 标准 CMS 保留完整 ContentInfo。国密封装只需借用原始 [0] EXPLICIT 字段供验签使用。
enum SignedData<'a> {
    Cms(&'a [u8]),
    Gm(&'a [u8]),
}

fn signed_data(token: Part<'_>) -> Result<(SignedData<'_>, Vec<Part<'_>>)> {
    let content = token.fields()?;
    if content.len() != 2 {
        return Err("SignedData 外层结构不完整".into());
    }
    let wrapper = content.at(1, 0xa0)?;
    let encoding = match content.at(0, 6)?.oid()?.as_str() {
        SIGNED_DATA_OID => SignedData::Cms(token.raw),
        GM_SIGNED_DATA_OID => SignedData::Gm(wrapper.raw),
        other => return Err(format!("不支持的 SignedData 类型 {other}")),
    };
    let fields = single(wrapper.body)?.fields()?;
    fields.at(0, 2)?;
    fields.at(1, 0x31)?;
    fields.at(2, 0x30)?;
    if fields.len() < 4 || fields.last().is_none_or(|v| v.tag() != 0x31) {
        return Err("CMS 签名信息不完整".into());
    }
    Ok((encoding, fields))
}

fn message(stamp: &mut Stamp, field: Part<'_>) -> Result<()> {
    let fields = field.fields()?;
    let oid = fields.at(0, 0x30)?.algorithm()?;
    let digest = fields.at(1, 4)?.body;
    if fields.len() != 2 || digest.is_empty() || digest.len() > 128 {
        return Err("时间戳摘要格式无效".into());
    }
    stamp.algorithm = input::ALGORITHMS
        .iter()
        .find(|a| a.1 == oid)
        .map(|a| a.0.to_string())
        .unwrap_or(oid);
    if input::md(&stamp.algorithm).is_ok_and(|md| md.size() != digest.len()) {
        return Err("时间戳摘要长度与算法不一致".into());
    }
    stamp.hash = hex(digest, "").to_ascii_lowercase();
    Ok(())
}

fn version(fields: &[Part<'_>]) -> Result<()> {
    if fields.at(0, 2)?.number()? != "1" {
        return Err("仅支持时间戳 v1".into());
    }
    Ok(())
}

fn read_request(stamp: &mut Stamp, fields: &[Part<'_>]) -> Result<()> {
    version(fields)?;
    message(stamp, fields.at(1, 0x30)?)?;
    stamp.kind = "request";
    stamp.cert_req = Some(false);
    let mut last = 0;
    for f in &fields[2..] {
        let order = match f.tag() {
            6 => {
                stamp.policy = Some(f.oid()?);
                1
            }
            2 => {
                stamp.nonce = Some(f.number()?);
                2
            }
            1 if f.body.len() == 1 => {
                stamp.cert_req = Some(f.body[0] != 0);
                3
            }
            0xa0 => 4,
            _ => return Err("申请可选字段无效".into()),
        };
        if order <= last {
            return Err("申请字段顺序错误或重复".into());
        }
        last = order;
    }
    Ok(())
}

fn read_status(stamp: &mut Stamp, status: Part<'_>) -> Result<()> {
    let fields = status.fields()?;
    let code = fields
        .at(0, 2)?
        .number()?
        .parse::<u8>()
        .map_err(|_| "响应状态无效")?;
    let label = match code {
        0 => "已签发",
        1 => "已修改后签发",
        2 => "拒绝签发",
        3 => "等待处理",
        4 => "撤销警告",
        5 => "撤销通知",
        _ => return Err("未知的时间戳响应状态".into()),
    };
    stamp.status = Some(code);
    stamp.status_text = label.into();
    for field in &fields[1..] {
        match field.tag() {
            0x30 => {
                for line in field.fields()? {
                    let text = std::str::from_utf8(line.expect(12)?.body)
                        .map_err(|_| "响应说明不是 UTF-8")?;
                    stamp.status_text.push_str(" · ");
                    stamp.status_text.extend(text.chars().take(256));
                }
            }
            3 if field.body.len() <= 8 => {
                let names = [
                    (0, "算法不支持"),
                    (2, "请求无效"),
                    (5, "数据格式错误"),
                    (14, "时间源不可用"),
                    (15, "策略不支持"),
                    (16, "扩展不支持"),
                    (17, "缺少附加信息"),
                    (25, "系统错误"),
                ];
                for (bit, name) in names {
                    if field
                        .body
                        .get(1 + bit / 8)
                        .is_some_and(|v| v & (128 >> (bit % 8)) != 0)
                    {
                        stamp.status_text.push_str(" · ");
                        stamp.status_text.push_str(name);
                    }
                }
            }
            _ => return Err("响应状态信息无效".into()),
        }
    }
    Ok(())
}

fn gen_time(field: Part<'_>) -> Result<OffsetDateTime> {
    let s = std::str::from_utf8(field.expect(24)?.body).map_err(|_| "签发时间无效")?;
    let s = s.strip_suffix('Z').ok_or("签发时间没有 UTC 标识")?;
    if !s.is_ascii()
        || s.len() < 14
        || s.len() > 24
        || !s[..14].bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 14
            && (!s[14..].starts_with('.')
                || s.len() == 15
                || !s[15..].bytes().all(|b| b.is_ascii_digit())))
    {
        return Err("签发时间格式错误".into());
    }
    let iso = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &s[..4],
        &s[4..6],
        &s[6..8],
        &s[8..10],
        &s[10..12],
        &s[12..]
    );
    OffsetDateTime::parse(&iso, &Rfc3339).map_err(|_| "签发日期无效".into())
}

struct Token<'a> {
    encoding: SignedData<'a>,
    content: Vec<u8>,
    signer: Vec<Part<'a>>,
    certificates: Vec<&'a [u8]>,
    at: i64,
}

fn parse_token<'a>(stamp: &mut Stamp, token: Part<'a>) -> Result<Token<'a>> {
    let (encoding, cms) = signed_data(token)?;
    stamp.signed_data_oid = Some(match encoding {
        SignedData::Cms(_) => SIGNED_DATA_OID,
        SignedData::Gm(_) => GM_SIGNED_DATA_OID,
    });
    let eci = cms[2].fields()?;
    if eci.len() != 2 || eci.at(0, 6)?.oid()? != TST_INFO {
        return Err("CMS 内容不是 TSTInfo".into());
    }
    let content = single(eci.at(1, 0xa0)?.body)?.octets()?;
    let info = single(&content)?.fields()?;
    version(&info)?;
    stamp.policy = Some(info.at(1, 6)?.oid()?);
    message(stamp, info.at(2, 0x30)?)?;
    stamp.serial = Some(info.at(3, 2)?.number()?);
    let at = gen_time(info.at(4, 24)?)?;
    stamp.gen_time = Some(at.format(&Rfc3339).map_err(|_| "无法显示时间")?);
    let mut last = 0;
    for field in &info[5..] {
        let index = match field.tag() {
            0x30 => 1,
            1 if field.body.len() == 1 => 2,
            2 => {
                stamp.nonce = Some(field.number()?);
                3
            }
            0xa0 => 4,
            0xa1 => {
                for ext in parts(field.body)? {
                    let fields = ext.fields()?;
                    if fields.get(1).is_some_and(|f| f.tag() == 1 && f.body != [0]) {
                        return Err("令牌包含未识别的关键扩展".into());
                    }
                }
                5
            }
            _ => return Err("TSTInfo 可选字段无效".into()),
        };
        if index <= last {
            return Err("TSTInfo 字段重复或乱序".into());
        }
        last = index;
    }
    let mut certs = Vec::new();
    for field in &cms[3..cms.len() - 1] {
        match field.tag() {
            0xa0 => {
                for cert in parts(field.body)? {
                    if certs.len() >= 32 {
                        return Err("令牌内证书超过 32 张".into());
                    }
                    if cert.tag() == 0x30 {
                        certs.push(cert.raw);
                    }
                }
            }
            0xa1 => {}
            _ => return Err("CMS 证书字段无效".into()),
        }
    }
    let signer = single(cms[cms.len() - 1].body)?.fields()?;
    let sig_oid = signer.at(4, 0x30)?.algorithm()?;
    signer.at(3, 0xa0)?;
    signer.at(5, 4)?;
    stamp.signature = Some(oid::algorithm(&sig_oid).into());
    let digest = signer.at(2, 0x30)?.algorithm()?;
    stamp.signer_digest = Some(
        input::ALGORITHMS
            .iter()
            .find(|a| a.1 == digest)
            .map(|a| a.0.to_string())
            .unwrap_or(digest),
    );
    stamp.certificate_ids = certs.iter().map(|c| digest_hex(c)).collect();
    Ok(Token {
        encoding,
        content,
        signer,
        certificates: certs,
        at: at.unix_timestamp(),
    })
}

fn envelope<'a>(data: &'a [u8], stamp: &mut Stamp) -> Result<Option<Token<'a>>> {
    let root = single(data)?;
    let fields = root.fields()?;
    let token = match fields.first().map(|v| v.tag()) {
        Some(2) => {
            read_request(stamp, &fields)?;
            return Ok(None);
        }
        Some(0x30) => {
            stamp.kind = "response";
            read_status(stamp, fields[0])?;
            if stamp.status.is_some_and(|s| s > 1) {
                if fields.len() != 1 {
                    return Err("失败响应不应带有时间戳令牌".into());
                }
                return Ok(None);
            }
            if fields.len() != 2 {
                return Err("成功响应必须有且仅有一个时间戳令牌".into());
            }
            fields[1]
        }
        Some(6) => {
            stamp.kind = "token";
            root
        }
        _ => return Err("无法识别时间戳类型".into()),
    };
    parse_token(stamp, token).map(Some)
}

// 证书、CRL、PKCS#7 同样以 SEQUENCE 开头，先匹配专属结构，不能把普通证书包识别成令牌。
fn candidate(data: &[u8]) -> Result<bool> {
    let root = single(data)?;
    let fields = root.fields()?;
    Ok(match fields.first().map(|v| v.tag()) {
        Some(2) => fields.get(1).is_some_and(|f| f.tag() == 0x30),
        Some(0x30) => {
            fields.len() <= 2 && fields[0].fields()?.first().is_some_and(|f| f.tag() == 2)
        }
        Some(6) => {
            let (_, cms) = signed_data(root)?;
            cms[2].fields()?.at(0, 6)?.oid()? == TST_INFO
        }
        _ => false,
    })
}

pub(super) fn load(data: &[u8], source: &str) -> Result<ImportResult> {
    if data.len() > MAX_INPUT_BYTES {
        return Err("时间戳超过 16 MiB".into());
    }
    let mut result = ImportResult::default();
    let mut stamp = Stamp {
        source: source.into(),
        der_base64: STANDARD.encode(data),
        fingerprint_sha256: digest_hex(data),
        ..Default::default()
    };
    if let Some(token) = envelope(data, &mut stamp)? {
        for (i, bytes) in token.certificates.iter().enumerate() {
            match x509_parser::parse_x509_certificate(bytes) {
                Ok(([], cert)) => result
                    .documents
                    .push(x509::certificate(source, i + 1, cert)),
                _ => result.issue(source, Some(i + 1), "时间戳内证书无法读取"),
            }
        }
        stamp.verification = verify::inspect(&token, &[], None);
    }
    result.timestamps.push(stamp);
    Ok(result)
}

pub(crate) fn recognize(data: &[u8], source: &str) -> Option<Result<ImportResult>> {
    candidate(data).unwrap_or(false).then(|| load(data, source))
}

#[cfg(test)]
mod tests {
    use super::*;

    // 只更换测试样本的外层类型，用同一份已签名数据核对两种封装的处理边界。
    fn with_type(response: &[u8], oid: &str) -> Vec<u8> {
        let fields = single(response).unwrap().fields().unwrap();
        let content = fields[1].fields().unwrap();
        let mut body = oid_der(oid).unwrap();
        body.extend_from_slice(content[1].raw);
        let mut result = fields[0].raw.to_vec();
        result.extend(encode(0x30, &body));
        encode(0x30, &result)
    }

    #[test]
    fn gm_accepts_sm3withsm2_but_not_rsa_or_unknown_content_types() {
        let sm2 = include_bytes!("../../../../Samples/timestamps/sm2.tsr");
        let rsa = include_bytes!("../../../../Samples/timestamps/rsa.tsr");
        for (data, expected) in [(sm2.as_slice(), "pass"), (rsa.as_slice(), "fail")] {
            let response = with_type(data, GM_SIGNED_DATA_OID);
            let report = verify_with(&STANDARD.encode(&response), &[], None).unwrap();
            let signature = report.checks.iter().find(|c| c.name == "令牌签名").unwrap();
            assert_eq!(signature.status, expected, "{}", signature.detail);
        }
        let unknown = with_type(sm2, "1.2.156.10197.6.1.4.2.3");
        assert!(load(&unknown, "response").is_err());
        assert!(verify_with(&STANDARD.encode(unknown), &[], None).is_err());
    }
}
