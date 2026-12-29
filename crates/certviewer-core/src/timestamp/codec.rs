//! RFC 3161 的结构访问器。保留 CMS 原始签名数据，允许签名外层使用 BER 不定长封装。
use num_bigint::BigUint;
use openssl::asn1::Asn1Object;
use x509_parser::asn1_rs::{Any, FromBer, Oid};

pub(super) type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy)]
pub(super) struct Part<'a> {
    pub raw: &'a [u8],
    pub body: &'a [u8],
}

pub(super) fn split(input: &[u8]) -> Result<(Part<'_>, &[u8])> {
    let (rest, value) = Any::from_ber(input).map_err(|_| "时间戳 ASN.1 编码不完整")?;
    if rest.len() >= input.len() || input[0] & 31 == 31 {
        return Err("不支持的 ASN.1 标签".into());
    }
    Ok((
        Part {
            raw: &input[..input.len() - rest.len()],
            body: value.data,
        },
        rest,
    ))
}

pub(super) fn single(input: &[u8]) -> Result<Part<'_>> {
    let (part, rest) = split(input)?;
    if !rest.is_empty() {
        return Err("时间戳对象后含额外数据".into());
    }
    Ok(part)
}

pub(super) fn parts(mut input: &[u8]) -> Result<Vec<Part<'_>>> {
    let mut items = Vec::new();
    while !input.is_empty() {
        if items.len() >= 1024 {
            return Err("时间戳集合超过 1024 项".into());
        }
        let (item, rest) = split(input)?;
        items.push(item);
        input = rest;
    }
    Ok(items)
}

pub(super) trait Fields<'a> {
    fn at(&self, index: usize, tag: u8) -> Result<Part<'a>>;
}
impl<'a> Fields<'a> for [Part<'a>] {
    fn at(&self, index: usize, tag: u8) -> Result<Part<'a>> {
        self.get(index).ok_or("时间戳缺少必填字段")?.expect(tag)
    }
}

impl<'a> Part<'a> {
    pub fn tag(self) -> u8 {
        self.raw[0]
    }
    pub fn expect(self, tag: u8) -> Result<Self> {
        if self.tag() != tag {
            return Err(format!("时间戳字段类型不符，预期 {tag:02X}"));
        }
        Ok(self)
    }
    pub fn fields(self) -> Result<Vec<Self>> {
        parts(self.expect(0x30)?.body)
    }
    pub fn oid(self) -> Result<String> {
        let bytes = self.expect(6)?.body;
        if bytes.is_empty() || bytes.len() > 128 || bytes.last().is_some_and(|b| b & 0x80 != 0) {
            return Err("无效的对象标识符".into());
        }
        let text = Oid::new(bytes.into()).to_id_string();
        if oid_bytes(&text)? != bytes {
            return Err("对象标识符编码不规范".into());
        }
        Ok(text)
    }
    pub fn algorithm(self) -> Result<String> {
        self.fields()?.at(0, 6)?.oid()
    }
    pub fn number(self) -> Result<String> {
        let bytes = self.expect(2)?.body;
        if bytes.is_empty()
            || bytes.len() > 256
            || bytes[0] & 128 != 0
            || (bytes.len() > 1 && bytes[0] == 0 && bytes[1] < 128)
        {
            return Err("无效的非负整数".into());
        }
        Ok(BigUint::from_bytes_be(bytes).to_string())
    }
    pub fn octets(self) -> Result<Vec<u8>> {
        if self.tag() == 4 {
            return Ok(self.body.to_vec());
        }
        let mut output = Vec::new();
        for chunk in parts(self.expect(0x24)?.body)? {
            output.extend_from_slice(chunk.expect(4)?.body);
        }
        Ok(output)
    }
}

fn oid_bytes(oid: &str) -> Result<Vec<u8>> {
    if oid.len() > 128
        || !oid.contains('.')
        || oid
            .split('.')
            .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("OID 应为点分数字".into());
    }
    Ok(Asn1Object::from_str(oid)
        .map_err(|_| "无效的 OID")?
        .as_slice()
        .to_vec())
}

// 按实际内容长度构造 DER 头，适用于申请字段和验签用的 ContentInfo 外层。
pub(super) fn encode(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut buffer = vec![tag];
    if data.len() < 128 {
        buffer.push(data.len() as u8);
    } else {
        let len = data.len().to_be_bytes();
        let n = len.iter().position(|b| *b != 0).unwrap_or(0);
        buffer.push(0x80 | (len.len() - n) as u8);
        buffer.extend_from_slice(&len[n..]);
    }
    buffer.extend_from_slice(data);
    buffer
}
pub(super) fn oid_der(oid: &str) -> Result<Vec<u8>> {
    Ok(encode(6, &oid_bytes(oid)?))
}
