use super::{codec::*, input::digest, load, signed_data};
use crate::{ImportResult, digest_hex, hex};
use lopdf::{Dictionary, Document, LoadOptions};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub kind: &'static str,
    pub file_sha256: String,
    pub revision_bytes: usize,
    pub file_bytes: usize,
    pub computed_hash: String,
    pub matches: bool,
}

fn ranges(dict: &Dictionary, data: &[u8], contents: &[u8]) -> Result<(usize, usize, usize)> {
    let ranges = dict
        .get(b"ByteRange")
        .and_then(|v| v.as_array())
        .map_err(|_| "签名字典缺少 ByteRange")?;
    let values = ranges
        .iter()
        .map(|n| {
            n.as_i64()
                .ok()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("ByteRange 偏移无效")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let [0, a, b, n] = values[..] else {
        return Err("需要两段从文件开头起算的 ByteRange".into());
    };
    let end = b
        .checked_add(n)
        .filter(|end| *end <= data.len())
        .ok_or("ByteRange 超过文件长度")?;
    if a == 0 || a >= b || n == 0 {
        return Err("ByteRange 为空或交叠".into());
    }
    // 确认唯一排除的范围确实为当前签名字典的 Contents。
    let gap = data[a..b]
        .strip_prefix(b"<")
        .and_then(|s| s.strip_suffix(b">"))
        .ok_or("未找到十六进制 Contents 边界")?;
    let compact: Vec<_> = gap
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !compact.eq_ignore_ascii_case(hex(contents, "").as_bytes()) {
        return Err("ByteRange 排除的内容与签名不一致".into());
    }
    if !data[..end].trim_ascii_end().ends_with(b"%%EOF") {
        return Err("ByteRange 没有覆盖完整 PDF 修订版".into());
    }
    Ok((a, b, end))
}

fn extract(dict: &Dictionary, file: &[u8], name: &str, fingerprint: &str) -> Result<ImportResult> {
    let contents = dict
        .get(b"Contents")
        .and_then(|v| v.as_str())
        .map_err(|_| "未找到签名 Contents")?;
    let (a, b, end) = ranges(dict, file, contents)?;
    let (value, padding) = split(contents)?;
    if padding.iter().any(|c| *c != 0) {
        return Err("签名容器尾部含非零数据".into());
    }
    let mut result = ImportResult::default();
    let mut bind = |token: Part<'_>, bytes: &[u8], kind: &'static str| -> Result<()> {
        let mut item = load(token.raw, name)?;
        let stamp = &mut item.timestamps[0];
        if stamp.kind != "token" {
            return Err("PDF 内嵌对象不是 TimeStampToken".into());
        }
        let computed_hash = hex(&digest(&stamp.algorithm, bytes)?, "").to_ascii_lowercase();
        stamp.pdf = Some(Binding {
            kind,
            file_sha256: fingerprint.into(),
            revision_bytes: end,
            file_bytes: file.len(),
            matches: stamp.hash == computed_hash,
            computed_hash,
        });
        result.append(item);
        Ok(())
    };
    let sub = dict
        .get(b"SubFilter")
        .and_then(|v| v.as_name())
        .unwrap_or_default();
    if sub == b"ETSI.RFC3161" {
        let signed = [&file[..a], &file[b..end]].concat();
        bind(value, &signed, "文档时间戳")?;
    } else {
        let (_, cms) = signed_data(value)?;
        for signer in parts(cms[cms.len() - 1].body)? {
            let fields = signer.fields()?;
            let index = if fields.get(3).is_some_and(|f| f.tag() == 0xa0) {
                5
            } else {
                4
            };
            let sig = fields.at(index, 4)?.body;
            if let Some(unsigned) = fields.get(index + 1) {
                for attr in parts(unsigned.expect(0xa1)?.body)? {
                    let rule = attr.fields()?;
                    if rule.at(0, 6)?.oid()? == "1.2.840.113549.1.9.16.2.14" {
                        for token in parts(rule.at(1, 0x31)?.body)? {
                            bind(token, sig, "签名值时间戳")?;
                        }
                    }
                }
            }
        }
    }
    Ok(result)
}

pub(crate) fn parse_pdf(file: &[u8], source: &str) -> ImportResult {
    let mut result = ImportResult::default();
    let options = LoadOptions {
        max_decompressed_size: Some(32 * 1024 * 1024),
        ..Default::default()
    };
    let Ok(doc) = Document::load_mem_with_options(file, options) else {
        result.issue(source, None, "无法读取 PDF，请检查是否损坏或加密");
        return result;
    };
    let fingerprint = digest_hex(file);
    for ((id, _), obj) in &doc.objects {
        let Ok(dict) = obj.as_dict() else { continue };
        let value = dict
            .get(b"V")
            .ok()
            .and_then(|v| v.as_dict().ok())
            .unwrap_or(dict);
        if !value.has(b"ByteRange") || !value.has(b"Contents") {
            continue;
        }
        let name = format!("{source} · 对象 {id}");
        match extract(value, file, &name, &fingerprint) {
            Ok(items) => result.append(items),
            Err(e) => result.issue(&name, None, e),
        }
        if result.timestamps.len() >= 128 || result.issues.len() >= 128 {
            result.issue(source, None, "PDF 解析达到 128 项上限");
            break;
        }
    }
    if result.timestamps.is_empty() && result.issues.is_empty() {
        result.issue(
            source,
            None,
            "PDF 中未发现 RFC 3161 文档时间戳或签名值时间戳",
        );
    }
    result
}
