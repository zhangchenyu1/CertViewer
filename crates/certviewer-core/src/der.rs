use serde::Serialize;

const MAX_NODES: usize = 20_000;
const MAX_DEPTH: usize = 48;

#[derive(Clone, Copy)]
pub(crate) struct Element {
    pub start: usize,
    pub body: usize,
    pub end: usize,
    pub class: u8,
    pub tag: u32,
    pub constructed: bool,
}

impl Element {
    pub fn is(self, class: u8, tag: u32) -> bool {
        self.class == class && self.tag == tag
    }
}

pub(crate) fn element(data: &[u8], start: usize) -> Result<Element, String> {
    let mut offset = start;
    let first = byte(data, &mut offset)?;
    let mut tag = u32::from(first & 0x1f);
    if tag == 31 {
        tag = 0;
        loop {
            let next = byte(data, &mut offset)?;
            if tag == 0 && next == 0x80 {
                return Err("ASN.1 标签编码无效".into());
            }
            tag = tag
                .checked_mul(128)
                .and_then(|value| value.checked_add(u32::from(next & 0x7f)))
                .ok_or("ASN.1 标签超出支持范围")?;
            if next & 0x80 == 0 {
                break;
            }
        }
        if tag < 31 {
            return Err("ASN.1 标签编码无效".into());
        }
    }
    let length_byte = byte(data, &mut offset)?;
    let length = if length_byte < 128 {
        usize::from(length_byte)
    } else {
        let count = usize::from(length_byte & 0x7f);
        if count == 0 {
            return Err("暂不支持 BER 不定长编码".into());
        }
        if count > size_of::<usize>() || data.get(offset) == Some(&0) {
            return Err("DER 长度编码无效".into());
        }
        let mut length = 0;
        for _ in 0..count {
            length = (length << 8) | usize::from(byte(data, &mut offset)?);
        }
        if length < 128 {
            return Err("DER 长度没有采用最短编码".into());
        }
        length
    };
    let end = offset
        .checked_add(length)
        .filter(|&end| end <= data.len())
        .ok_or("ASN.1 内容超出数据范围")?;
    Ok(Element {
        start,
        body: offset,
        end,
        class: first >> 6,
        tag,
        constructed: first & 0x20 != 0,
    })
}

fn byte(data: &[u8], offset: &mut usize) -> Result<u8, String> {
    let value = *data.get(*offset).ok_or("ASN.1 数据已截断")?;
    *offset += 1;
    Ok(value)
}

pub(crate) fn children(data: &[u8], parent: Element) -> Result<Vec<Element>, String> {
    if !parent.constructed {
        return Err("预期 ASN.1 构造类型".into());
    }
    let mut offset = parent.body;
    let mut result = Vec::new();
    while offset < parent.end {
        if result.len() == MAX_NODES {
            return Err("ASN.1 同层节点超过查看上限".into());
        }
        let child = element(&data[..parent.end], offset)?;
        offset = child.end;
        result.push(child);
    }
    Ok(result)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    pub label: String,
    pub offset: usize,
    pub header_bytes: usize,
    pub content_bytes: usize,
    pub preview: String,
    pub children: Vec<Node>,
}

pub(crate) fn tree(data: &[u8]) -> Result<Node, String> {
    let root = element(data, 0)?;
    if root.end != data.len() {
        return Err("DER 对象后含有额外数据".into());
    }
    let mut remaining = MAX_NODES;
    convert(data, root, 0, &mut remaining)
}

fn convert(
    data: &[u8],
    item: Element,
    depth: usize,
    remaining: &mut usize,
) -> Result<Node, String> {
    if depth > MAX_DEPTH || *remaining == 0 {
        return Err("ASN.1 树超过查看上限，仍可使用十六进制视图".into());
    }
    *remaining -= 1;
    let mut nested = Vec::new();
    if item.constructed {
        for child in children(data, item)? {
            nested.push(convert(data, child, depth + 1, remaining)?);
        }
    }
    let preview = if item.constructed {
        String::new()
    } else {
        crate::preview_hex(&data[item.body..item.end], 24)
    };
    Ok(Node {
        label: tag_name(item),
        offset: item.start,
        header_bytes: item.body - item.start,
        content_bytes: item.end - item.body,
        preview,
        children: nested,
    })
}

fn tag_name(item: Element) -> String {
    if item.class != 0 {
        let class = ["UNIVERSAL", "APPLICATION", "CONTEXT", "PRIVATE"][usize::from(item.class)];
        return format!("{class} [{}]", item.tag);
    }
    match item.tag {
        1 => "BOOLEAN",
        2 => "INTEGER",
        3 => "BIT STRING",
        4 => "OCTET STRING",
        5 => "NULL",
        6 => "OBJECT IDENTIFIER",
        10 => "ENUMERATED",
        12 => "UTF8String",
        16 => "SEQUENCE",
        17 => "SET",
        19 => "PrintableString",
        22 => "IA5String",
        23 => "UTCTime",
        24 => "GeneralizedTime",
        30 => "BMPString",
        _ => return format!("UNIVERSAL [{}]", item.tag),
    }
    .into()
}
