//! 仅在用户点击并确认后发起请求。凭据限定在本次调用，不写配置、不自动跟随跳转或重试签发。
use base64::{Engine, engine::general_purpose::STANDARD};
use certviewer_core::{
    ImportResult, MAX_INPUT_BYTES, parse_input,
    timestamp::{Original, Stamp, calculate},
};
use reqwest::{
    Url,
    blocking::Client,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
    redirect, retry,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{io::Read, time::Duration};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceRequest {
    endpoint: String,
    authorization: String,
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Operation {
    Rfc { tsq: String },
    Issue { tsq: String },
    Verify { tsp: String, hash: String },
    SearchSerial { serial: String },
    SearchResponse { tsp: String },
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ServiceResponse {
    imported: Option<ImportResult>,
    verified_time: Option<String>,
    records: Vec<Record>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    serial: String,
    kind: String,
    status: String,
    at: String,
    error: String,
    response: Option<String>,
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn endpoint(text: &str) -> Result<Url, String> {
    let url = Url::parse(text.trim()).map_err(|_| "请输入完整服务地址")?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || url.host_str().is_none()
    {
        return Err("请使用无凭据、查询参数和片段的服务地址".into());
    }
    if url.scheme() != "https"
        && !(url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost")))
    {
        return Err("外部服务须使用 HTTPS，仅本机允许 HTTP".into());
    }
    Ok(url)
}

fn decode(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > MAX_INPUT_BYTES.div_ceil(3) * 4 {
        return Err("报文过大".into());
    }
    STANDARD.decode(text).map_err(|_| "报文 Base64 无效".into())
}

fn stamp(bytes: &[u8], kind: &str) -> Result<Stamp, String> {
    if bytes.first() != Some(&0x30) {
        return Err("需要 ASN.1 时间戳对象".into());
    }
    let mut parsed = parse_input(bytes, "待提交时间戳");
    if parsed.timestamps.len() != 1 || parsed.timestamps[0].kind != kind {
        return Err("所选报文类型不符".into());
    }
    Ok(parsed.timestamps.remove(0))
}

fn payload(op: &Operation) -> Result<(&'static str, Vec<u8>), String> {
    let body = match op {
        Operation::Rfc { tsq } | Operation::Issue { tsq } => {
            let data = decode(tsq)?;
            stamp(&data, "request")?;
            if matches!(op, Operation::Rfc { .. }) {
                return Ok(("application/timestamp-query", data));
            }
            json!({"tsq":tsq})
        }
        Operation::Verify { tsp, hash } => {
            let token = stamp(&decode(tsp)?, "response")?;
            if token.serial.is_none() {
                return Err("无法使用未签发响应".into());
            }
            let hash = calculate(&token.algorithm, Original::Hex(hash.clone()))?;
            if hash != token.hash {
                return Err("原文摘要不一致，已取消联网".into());
            }
            if !matches!(
                token.algorithm.as_str(),
                "SHA1" | "SHA256" | "SHA512" | "SM3"
            ) {
                return Err("该服务不支持此摘要算法".into());
            }
            json!({"tsp":tsp,"hash":hash,"alg":token.algorithm})
        }
        Operation::SearchSerial { serial } => {
            if !matches!(serial.len(), 19 | 32) || !serial.bytes().all(|b| b.is_ascii_digit()) {
                return Err("请输入 19 位或 32 位数字流水号".into());
            }
            json!({"tsSn":serial})
        }
        Operation::SearchResponse { tsp } => {
            if stamp(&decode(tsp)?, "response")?.serial.is_none() {
                return Err("查询需要已签发响应".into());
            }
            json!({"tsBase64":tsp})
        }
    };
    Ok(("application/json", body.to_string().into_bytes()))
}

fn reply(data: &[u8], op: &Operation) -> Result<ServiceResponse, String> {
    let mut out = ServiceResponse::default();
    let mut bytes = None;
    if matches!(op, Operation::Rfc { .. }) && data.first() == Some(&0x30) {
        bytes = Some(data.to_vec());
    } else {
        let mut json: Value = serde_json::from_slice(data)
            .map_err(|_| "服务返回格式异常，请检查服务地址和认证方式")?;
        if json["success"] != true || json["code"] != "SUCCESS" {
            let code = scalar(&json["code"]);
            let label = if code.len() <= 45
                && code
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                code
            } else {
                String::new()
            };
            return Err(format!(
                "服务未确认成功 {label}，请检查报文、接口授权或签发记录"
            ));
        }
        let result = json["result"].take();
        match op {
            Operation::Rfc { .. } => return Err("RFC 3161 接口未返回二进制响应".into()),
            Operation::Issue { .. } => {
                bytes = Some(decode(result.as_str().ok_or("缺少签发响应")?)?)
            }
            Operation::Verify { .. } => {
                let at = scalar(&result);
                if at.trim().is_empty() || at.len() > 64 {
                    return Err("复核结果缺少签发时间".into());
                }
                out.verified_time = Some(at);
            }
            Operation::SearchSerial { .. } | Operation::SearchResponse { .. } => {
                let rows = result.as_array().ok_or("查询结果应为数组")?;
                for row in rows {
                    // 超长流水号以字符串传输，不能把浮点数舍入后的值用作记录标识。
                    let serial = match &row["tsSn"] {
                        Value::String(s)
                            if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) =>
                        {
                            s.clone()
                        }
                        Value::Number(n) if n.is_u64() => n.to_string(),
                        _ => return Err("记录流水号缺失或精度不明".into()),
                    };
                    let code = scalar(&row["resStatus"]["value"]);
                    let status = match code.as_str() {
                        "1" => "成功",
                        "0" => "失败",
                        "-1" => "异常",
                        _ => "状态未知",
                    };
                    out.records.push(Record {
                        serial,
                        kind: scalar(&row["tsType"]),
                        status: status.into(),
                        at: scalar(&row["authorityTime"]),
                        error: scalar(&row["errorInfo"]).chars().take(300).collect(),
                        response: row["tsBase64"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(String::from),
                    });
                }
            }
        }
    }
    if let Some(bytes) = bytes {
        let parsed = parse_input(&bytes, "在线签发.tsr");
        let [issued] = parsed.timestamps.as_slice() else {
            return Err("未收到可读取的时间戳响应".into());
        };
        if issued.kind != "response" {
            return Err("服务返回的不是完整 TSR".into());
        }
        out.imported = Some(parsed);
    }
    Ok(out)
}

pub fn call(params: ServiceRequest) -> Result<ServiceResponse, String> {
    let url = endpoint(&params.endpoint)?;
    let (mime, body) = payload(&params.operation)?;
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(8))
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .build()
        .map_err(|_| "网络初始化失败")?;
    let mut request = client.post(url).header(CONTENT_TYPE, mime).body(body);
    if !params.authorization.trim().is_empty() {
        let mut value = HeaderValue::from_str(params.authorization.trim())
            .map_err(|_| "Authorization 格式无效")?;
        value.set_sensitive(true);
        request = request.header(AUTHORIZATION, value);
    }
    let response = request.send().map_err(|e| {
        if e.is_timeout() {
            "请求超时，请查询记录后再决定是否重试"
        } else {
            "连接失败，请检查网络与 TLS 证书"
        }
    })?;
    if !response.status().is_success() {
        return Err(format!("服务返回 HTTP {}", response.status().as_u16()));
    }
    let mut data = Vec::new();
    response
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "读取服务响应失败")?;
    if data.len() > MAX_INPUT_BYTES {
        return Err("服务响应超过 16 MiB".into());
    }
    reply(&data, &params.operation)
}

#[cfg(test)]
mod tests;
