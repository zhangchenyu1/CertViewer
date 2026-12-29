use super::codec::*;
use crate::{decode_base64, hex};
use openssl::{
    hash::{Hasher, MessageDigest, hash},
    rand::rand_bytes,
};
use serde::Deserialize;
use std::{fs::File, io::Read};

type Algorithm = (&'static str, &'static str, fn() -> MessageDigest);
pub(super) const SM3_OID: &str = "1.2.156.10197.1.401";
pub(super) const ALGORITHMS: &[Algorithm] = &[
    ("SHA1", "1.3.14.3.2.26", MessageDigest::sha1),
    ("SHA256", "2.16.840.1.101.3.4.2.1", MessageDigest::sha256),
    ("SHA384", "2.16.840.1.101.3.4.2.2", MessageDigest::sha384),
    ("SHA512", "2.16.840.1.101.3.4.2.3", MessageDigest::sha512),
    ("SM3", SM3_OID, MessageDigest::sm3),
];

pub(super) fn md(algorithm: &str) -> Result<MessageDigest> {
    ALGORITHMS
        .iter()
        .find(|(name, oid, _)| algorithm == *name || algorithm == *oid)
        .map(|(_, _, make)| make())
        .ok_or_else(|| format!("不支持的摘要算法 {algorithm}"))
}

pub(super) fn digest(alg: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    Ok(hash(md(alg)?, bytes).map_err(|_| "计算摘要失败")?.to_vec())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "value")]
pub enum Original {
    Text(String),
    File(String),
    Hex(String),
    Base64(String),
}

/// 文件走流式摘要，既不把原文传入 WebView，也不受证书查看器的对象大小限制。
pub fn calculate(algorithm: &str, source: Original) -> Result<String> {
    let method = md(algorithm)?;
    let bytes = match source {
        Original::Text(s) => digest(algorithm, s.as_bytes())?,
        Original::File(path) => {
            let mut file = File::open(path).map_err(|e| format!("无法打开原文文件，{e}"))?;
            let before = file.metadata().map_err(|_| "无法读取原文属性")?;
            if !before.is_file() {
                return Err("请选择普通文件".into());
            }
            let mut hasher = Hasher::new(method).map_err(|_| "摘要初始化失败")?;
            let mut buf = vec![0; 128 * 1024];
            let mut total = 0;
            loop {
                let n = file.read(&mut buf).map_err(|_| "读取原文失败")?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                hasher.update(&buf[..n]).map_err(|_| "更新摘要失败")?;
            }
            let after = file.metadata().map_err(|_| "无法复核原文属性")?;
            if total != before.len()
                || after.len() != total
                || before.modified().ok() != after.modified().ok()
            {
                return Err("计算期间文件发生变化，请重新选择".into());
            }
            hasher.finish().map_err(|_| "计算摘要失败")?.to_vec()
        }
        Original::Hex(s) => {
            let value: String = s
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != ':')
                .collect();
            if !value.is_ascii() || !value.len().is_multiple_of(2) {
                return Err("十六进制摘要无效".into());
            }
            (0..value.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&value[i..i + 2], 16))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| "十六进制摘要无效")?
        }
        Original::Base64(s) => decode_base64(&s)?,
    };
    if bytes.len() != method.size() {
        return Err(format!("{algorithm} 摘要应为 {} 字节", method.size()));
    }
    Ok(hex(&bytes, "").to_ascii_lowercase())
}

/// 按 RFC 3161 生成 TimeStampReq。默认由界面开启独立随机数和返回签名证书。
pub fn request(
    algorithm: &str,
    imprint: &str,
    policy: &str,
    nonce: bool,
    cert_req: bool,
) -> Result<Vec<u8>> {
    let oid = ALGORITHMS
        .iter()
        .find(|a| a.0 == algorithm)
        .ok_or("不支持的摘要算法")?
        .1;
    let normalized = calculate(algorithm, Original::Hex(imprint.into()))?;
    let mut id = oid_der(oid)?;
    id.extend_from_slice(&[5, 0]);
    let mut message = encode(0x30, &id);
    let bytes = (0..normalized.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&normalized[i..i + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| "摘要无效")?;
    message.extend(encode(4, &bytes));
    let mut fields = vec![2, 1, 1];
    fields.extend(encode(0x30, &message));
    if !policy.trim().is_empty() {
        fields.extend(oid_der(policy.trim())?);
    }
    if nonce {
        let mut value = [0; 16];
        rand_bytes(&mut value).map_err(|_| "生成随机数失败")?;
        value[0] = (value[0] & 0x7f) | 0x40;
        fields.extend(encode(2, &value));
    }
    if cert_req {
        fields.extend_from_slice(&[1, 1, 0xff]);
    }
    Ok(encode(0x30, &fields))
}
