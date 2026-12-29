use super::{
    SIGNED_DATA_OID, SignedData, Stamp, TST_INFO, Token,
    codec::*,
    envelope,
    input::{SM3_OID, digest},
};
use crate::{MAX_INPUT_BYTES, decode_base64, digest_hex, x509::SM2_CURVE};
use openssl::{
    cms::{CMSOptions, CmsContentInfo},
    stack::Stack,
    x509::{
        X509, X509PurposeId, X509StoreContext, store::X509StoreBuilder, verify::X509VerifyParam,
    },
};
use serde::Serialize;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    pub signer: Option<String>,
    pub checks: Vec<Finding>,
}

#[derive(Serialize)]
pub struct Finding {
    pub name: &'static str,
    pub status: &'static str,
    pub detail: String,
}

impl Verification {
    fn add(&mut self, name: &'static str, status: &'static str, detail: &str) {
        self.checks.push(Finding {
            name,
            status,
            detail: detail.into(),
        })
    }
    fn test(&mut self, name: &'static str, outcome: Result<()>, passed: &str) {
        match outcome {
            Ok(()) => self.add(name, "pass", passed),
            Err(e) => self.add(name, "fail", &e),
        }
    }
}

fn cert_data(text: &str) -> Result<Vec<u8>> {
    if text.len() > 2 * 1024 * 1024 {
        return Err("单张验证证书过大".into());
    }
    let bytes = decode_base64(text)?;
    single(&bytes)?.expect(0x30)?;
    X509::from_der(&bytes).map_err(|_| "验证材料不是 X.509 证书")?;
    Ok(bytes)
}

/// 附加证书只能用于寻找签名人和补齐中间链。只有显式选择的根才会写入本次内存信任库。
pub fn verify_with(encoded: &str, extra: &[String], root: Option<&str>) -> Result<Verification> {
    if encoded.len() > MAX_INPUT_BYTES.div_ceil(3) * 4
        || extra.len() > 64
        || extra.iter().map(|s| s.len()).sum::<usize>() > MAX_INPUT_BYTES
    {
        return Err("时间戳或验证材料超过上限".into());
    }
    let data = decode_base64(encoded)?;
    let token = envelope(&data, &mut Stamp::default())?.ok_or("未包含可验证的令牌")?;
    let extras = extra
        .iter()
        .map(|s| cert_data(s))
        .collect::<Result<Vec<_>>>()?;
    let anchor = root.map(cert_data).transpose()?;
    Ok(inspect(&token, &extras, anchor.as_deref()))
}

fn same_issuer_serial(cert: &X509, issuer: &[u8], number: Part<'_>) -> bool {
    let Ok(issuer_der) = cert.issuer_name().to_der() else {
        return false;
    };
    let Ok(serial) = cert.serial_number().to_bn().and_then(|bn| bn.to_dec_str()) else {
        return false;
    };
    issuer_der == issuer && number.number().is_ok_and(|s| s == serial.to_string())
}

fn matches_id(cert: &X509, id: Part<'_>) -> bool {
    match id.tag() {
        0x30 => id
            .fields()
            .is_ok_and(|v| v.len() == 2 && same_issuer_serial(cert, v[0].raw, v[1])),
        0x80 => cert
            .subject_key_id()
            .is_some_and(|v| v.as_slice() == id.body),
        _ => false,
    }
}

// RFC 5816 允许 v1 和 v2 共存。所有出现的 SigningCertificate 属性都必须指向实际签名证书。
fn signing_certificate(attr: Part<'_>, v2: bool, der: &[u8], cert: &X509) -> Result<()> {
    let list = attr.fields()?.at(0, 0x30)?.fields()?;
    let id = list.at(0, 0x30)?.fields()?;
    let explicit = v2 && id.first().is_some_and(|v| v.tag() == 0x30);
    let algorithm = if explicit {
        id[0].algorithm()?
    } else if v2 {
        "SHA256".into()
    } else {
        "SHA1".into()
    };
    let offset = usize::from(explicit);
    if id.at(offset, 4)?.body != digest(&algorithm, der)? || id.len() > offset + 2 {
        return Err("ESS 签名证书摘要不匹配".into());
    }
    if let Some(pair) = id.get(offset + 1) {
        let pair = pair.fields()?;
        let names = pair.at(0, 0x30)?.fields()?;
        let serial = pair.at(1, 2)?;
        if !names
            .iter()
            .any(|name| name.tag() == 0xa4 && same_issuer_serial(cert, name.body, serial))
        {
            return Err("ESS 签名证书颁发者或序列号不匹配".into());
        }
    }
    Ok(())
}

fn attributes(token: &Token<'_>, der: &[u8], cert: &X509) -> Result<()> {
    let mut found = [false; 4];
    let attributes = parts(token.signer[3].body)?;
    for attr in attributes {
        let fields = attr.fields()?;
        let index = match fields.at(0, 6)?.oid()?.as_str() {
            "1.2.840.113549.1.9.3" => 0,
            "1.2.840.113549.1.9.4" => 1,
            "1.2.840.113549.1.9.16.2.12" => 2,
            "1.2.840.113549.1.9.16.2.47" => 3,
            _ => continue,
        };
        if found[index] || fields.len() != 2 {
            return Err("CMS 必需签名属性重复或存在额外字段".into());
        }
        found[index] = true;
        let value = single(fields.at(1, 0x31)?.body)?;
        match index {
            0 if value.oid()? != TST_INFO => return Err("签名内容类型不匹配".into()),
            1 if value.expect(4)?.body
                != digest(&token.signer[2].algorithm()?, &token.content)? =>
            {
                return Err("签名属性中的 TSTInfo 摘要不符".into());
            }
            2 | 3 => signing_certificate(value, index == 3, der, cert)?,
            _ => {}
        }
    }
    if !(found[0] && found[1] && (found[2] || found[3])) {
        return Err("缺少签名内容类型、消息摘要或 ESS 证书标识".into());
    }
    Ok(())
}

fn check_gm_signer(token: &Token<'_>, der: &[u8]) -> Result<()> {
    // 约束的是签名人的算法，原文摘要算法由 TSTInfo 独立指定。
    if token.signer[2].algorithm()? != SM3_OID
        || !matches!(
            token.signer[4].algorithm()?.as_str(),
            SM2_CURVE | "1.2.156.10197.1.501"
        )
    {
        return Err("国密 SignedData 需要 SM2 签名和 SM3 签名摘要".into());
    }
    let Ok(([], cert)) = x509_parser::parse_x509_certificate(der) else {
        return Err("无法读取国密签名证书".into());
    };
    let key = &cert.public_key().algorithm;
    let oid = key.algorithm.to_id_string();
    let sm2 = oid == SM2_CURVE
        || (oid == "1.2.840.10045.2.1"
            && key
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .is_some_and(|curve| curve.to_id_string() == SM2_CURVE));
    if !sm2 {
        return Err("国密 SignedData 需要 SM2 签名证书".into());
    }
    Ok(())
}

fn signature(token: &Token<'_>, der: &[u8], cert: &X509) -> Result<()> {
    let mut cms = match token.encoding {
        SignedData::Cms(raw) => CmsContentInfo::from_der(raw),
        SignedData::Gm(wrapper) => {
            check_gm_signer(token, der)?;
            // OpenSSL 按 ContentInfo 的类型分派解码器。仅在验签时重包外层，
            // [0] 中的 SignedData、签名属性、签名值及 TSTInfo 全部沿用原始字节。
            let mut body = oid_der(SIGNED_DATA_OID)?;
            body.extend_from_slice(wrapper);
            CmsContentInfo::from_der(&encode(0x30, &body))
        }
    }
    .map_err(|_| "无法解码 CMS")?;
    let mut signer = Stack::new().map_err(|_| "无法建立证书列表")?;
    signer.push(cert.clone()).map_err(|_| "无法加载签名证书")?;
    let mut output = Vec::new();
    // 只分离证书链校验，签名属性和内容校验均由 OpenSSL 执行。
    let options = CMSOptions::BINARY | CMSOptions::NOINTERN | CMSOptions::NO_SIGNER_CERT_VERIFY;
    cms.verify(Some(&signer), None, None, Some(&mut output), options)
        .map_err(|e| {
            format!(
                "CMS 验签未通过，{}",
                e.errors()
                    .last()
                    .and_then(|e| e.reason())
                    .unwrap_or("签名或算法无效")
            )
        })?;
    if output != token.content {
        return Err("验签内容与所查看的 TSTInfo 不一致".into());
    }
    Ok(())
}

fn chain(at: i64, leaf: &X509, anchor: &[u8], pool: &[&[u8]]) -> Result<String> {
    let (_, ca) = x509_parser::parse_x509_certificate(anchor).map_err(|_| "根证书无法解析")?;
    if !ca.is_ca() || ca.subject() != ca.issuer() {
        return Err("请选择自签名 CA 根证书".into());
    }
    let fail = |_: openssl::error::ErrorStack| "证书链初始化失败";
    let root = X509::from_der(anchor).map_err(fail)?;
    let key = root.public_key().map_err(fail)?;
    if !root.verify(&key).map_err(fail)? {
        return Err("根证书自签名校验未通过".into());
    }
    let mut store = X509StoreBuilder::new().map_err(fail)?;
    store.add_cert(root).map_err(fail)?;
    let mut params = X509VerifyParam::new().map_err(fail)?;
    params.set_time(at as _);
    params
        .set_purpose(X509PurposeId::TIMESTAMP_SIGN)
        .map_err(fail)?;
    store.set_param(&params).map_err(fail)?;
    let mut candidates = Stack::new().map_err(fail)?;
    for bytes in pool {
        if *bytes != anchor {
            let cert = X509::from_der(bytes).map_err(fail)?;
            if cert != *leaf {
                candidates.push(cert).map_err(fail)?;
            }
        }
    }
    let mut ctx = X509StoreContext::new().map_err(fail)?;
    ctx.init(&store.build(), leaf, &candidates, |ctx| {
        if ctx.verify_cert()? {
            let len = ctx.chain().map_or(0, |c| c.len());
            Ok(Ok(format!("签发时可追溯至所选根证书，共 {len} 张证书")))
        } else {
            Ok(Err(format!(
                "第 {} 层，{}",
                ctx.error_depth(),
                ctx.error().error_string()
            )))
        }
    })
    .map_err(fail)?
}

fn leaf_checks(report: &mut Verification, der: &[u8], at: i64) {
    let Ok(([], cert)) = x509_parser::parse_x509_certificate(der) else {
        report.add("TSA 证书", "fail", "证书解析失败");
        return;
    };
    // EKU 必须为关键扩展，且仅包含 id-kp-timeStamping。
    let usage = cert.extended_key_usage().ok().flatten().is_some_and(|ext| {
        let u = ext.value;
        ext.critical
            && u.time_stamping
            && !(u.any
                || u.client_auth
                || u.server_auth
                || u.code_signing
                || u.email_protection
                || u.ocsp_signing)
            && u.other.is_empty()
    });
    let signing = matches!(cert.key_usage(), Ok(None))
        || cert
            .key_usage()
            .ok()
            .flatten()
            .is_some_and(|v| v.value.digital_signature() || v.value.non_repudiation());
    if usage && signing && !cert.is_ca() {
        report.add("TSA 证书用途", "pass", "专用于时间戳签名");
    } else {
        report.add(
            "TSA 证书用途",
            "fail",
            "需时间戳专用关键 EKU、签名用途及终端实体证书",
        );
    }
    if cert.validity().not_before.timestamp() <= at && at <= cert.validity().not_after.timestamp() {
        report.add("签发时有效期", "pass", "签发时间在签名证书有效期内");
    } else {
        report.add("签发时有效期", "fail", "签发时间超出签名证书有效期");
    }
}

pub(super) fn inspect(token: &Token<'_>, extra: &[Vec<u8>], root: Option<&[u8]>) -> Verification {
    let mut report = Verification::default();
    let mut pool = token.certificates.clone();
    for bytes in extra {
        if !pool.contains(&bytes.as_slice()) {
            pool.push(bytes)
        }
    }
    let mut matched = pool.iter().filter_map(|der| {
        let cert = X509::from_der(der).ok()?;
        matches_id(&cert, token.signer[1]).then_some((*der, cert))
    });
    let Some((der, cert)) = matched.next() else {
        report.add(
            "令牌签名",
            "unknown",
            "缺少与 SignerIdentifier 匹配的签名证书",
        );
        return report;
    };
    if matched.any(|(other, _)| other != der) {
        report.add("令牌签名", "fail", "签名人标识对应多张不同的证书");
        return report;
    }
    report.signer = Some(digest_hex(der));
    report.test(
        "签名属性",
        attributes(token, der, &cert),
        "TSTInfo 类型、摘要、ESS 证书标识一致",
    );
    report.test(
        "令牌签名",
        signature(token, der, &cert),
        match token.encoding {
            SignedData::Cms(_) => "CMS 签名和内容校验通过",
            SignedData::Gm(_) => "国密 SignedData 的 SM2 签名和内容校验通过",
        },
    );
    leaf_checks(&mut report, der, token.at);
    if let Some(root) = root {
        match chain(token.at, &cert, root, &pool) {
            Ok(detail) => report.add("证书链", "pass", &detail),
            Err(e) => report.add("证书链", "fail", &e),
        }
    } else {
        report.add("证书链", "unknown", "未指定信任根");
    }
    report.add("吊销状态", "unknown", "未获取签发时的 CRL / OCSP 证据");
    report
}
