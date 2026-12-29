use base64::{Engine, engine::general_purpose::STANDARD};
use certviewer_core::{
    parse_input, parse_text,
    timestamp::{Original, Stamp, calculate, request, verify_with},
};

const RSA: &[u8] = include_bytes!("../../../Samples/timestamps/rsa.tsr");
const SM2: &[u8] = include_bytes!("../../../Samples/timestamps/sm2.tsr");
const GM: &[u8] = include_bytes!("../../../Samples/timestamps/gm.tsr");
const RSA_ROOT: &[u8] = include_bytes!("../../../Samples/timestamps/rsa-root.pem");
const SM2_ROOT: &[u8] = include_bytes!("../../../Samples/timestamps/sm2-root.pem");
const GM_ROOT: &[u8] = include_bytes!("../../../Samples/timestamps/gm-root.pem");
const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn stamp(data: &[u8]) -> Stamp {
    let mut parsed = parse_input(data, "response");
    assert!(
        parsed.issues.is_empty(),
        "{:?}",
        serde_json::to_value(&parsed.issues).unwrap()
    );
    assert_eq!(parsed.timestamps.len(), 1);
    parsed.timestamps.remove(0)
}

#[test]
fn matches_independent_abc_tsqs_and_handles_encodings() {
    let der = request("SHA256", SHA, "", false, true).unwrap();
    assert_eq!(
        STANDARD.encode(&der),
        "MDkCAQEwMTANBglghkgBZQMEAgEFAAQgungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0BAf8="
    );
    assert_eq!(stamp(&der).hash, SHA);
    assert_eq!(
        parse_text(&STANDARD.encode(&der), "clip").timestamps[0].cert_req,
        Some(true)
    );
    let hash = calculate("SHA256", Original::Text("abc".into())).unwrap();
    assert_eq!(hash, SHA);
    assert_ne!(
        calculate("SHA256", Original::Text("abc\n".into())).unwrap(),
        SHA
    );
    let b64 = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
    assert_eq!(
        calculate("SHA256", Original::Base64(b64.into())).unwrap(),
        SHA
    );
    assert_ne!(
        calculate("SHA256", Original::Base64(b64.replacen('u', "U", 1))).unwrap(),
        SHA
    );
    assert!(calculate("SHA256", Original::Hex("abcd".into())).is_err());
    for algorithm in ["SHA1", "SHA256", "SHA384", "SHA512", "SM3"] {
        let hash = calculate(algorithm, Original::Text("abc".into())).unwrap();
        let make = || stamp(&request(algorithm, &hash, "1.2.3.4", true, false).unwrap());
        let first = make();
        assert_ne!(first.nonce, make().nonce);
        assert_eq!(first.hash, hash);
        assert_eq!(first.policy.unwrap(), "1.2.3.4");
        assert_eq!(first.cert_req, Some(false));
    }
}

#[test]
fn rsa_sm2_and_explicit_trust_at_signing_time() {
    for (bytes, query, root, other) in [
        (
            RSA,
            include_bytes!("../../../Samples/timestamps/rsa.tsq").as_slice(),
            RSA_ROOT,
            SM2_ROOT,
        ),
        (
            SM2,
            include_bytes!("../../../Samples/timestamps/sm2.tsq").as_slice(),
            SM2_ROOT,
            RSA_ROOT,
        ),
        (
            GM,
            include_bytes!("../../../Samples/timestamps/gm.tsq").as_slice(),
            GM_ROOT,
            SM2_ROOT,
        ),
    ] {
        let doc = stamp(bytes);
        assert_eq!(doc.hash, stamp(query).hash);
        assert_eq!(doc.nonce, stamp(query).nonce);
        assert_eq!(
            doc.verification.signer.as_ref(),
            doc.certificate_ids.first()
        );
        let ca = parse_input(root, "root").documents.remove(0).der_base64;
        let wrong = parse_input(other, "other").documents.remove(0).der_base64;
        for (trust, expect) in [
            (None, "unknown"),
            (Some(&ca), "pass"),
            (Some(&wrong), "fail"),
        ] {
            let report = verify_with(
                &doc.der_base64,
                std::slice::from_ref(&ca),
                trust.map(String::as_str),
            )
            .unwrap();
            assert_eq!(report.checks.len(), 6);
            for check in report.checks {
                let expected = match check.name {
                    "证书链" => expect,
                    "吊销状态" => "unknown",
                    _ => "pass",
                };
                assert_eq!(
                    check.status, expected,
                    "{} {} {}",
                    doc.algorithm, check.name, check.detail
                );
            }
        }
    }
}

#[test]
fn detects_content_and_signature_changes() {
    for (data, signature) in [
        (RSA, true),
        (SM2, true),
        (RSA, false),
        (GM, true),
        (GM, false),
    ] {
        let mut bytes = data.to_vec();
        let index = if signature {
            bytes.len() - 1
        } else {
            let prefix = if data == GM {
                [0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee]
            } else {
                [0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01]
            };
            bytes.windows(6).position(|s| s == prefix).unwrap()
        };
        bytes[index] ^= 1;
        let doc = stamp(&bytes);
        assert!(
            doc.verification
                .checks
                .iter()
                .any(|c| c.name == "令牌签名" && c.status == "fail")
        );
    }
}

#[test]
fn gm_response_and_standalone_token_keep_their_original_bytes() {
    use x509_parser::asn1_rs::{Any, FromBer};

    let (_, response) = Any::from_ber(GM).unwrap();
    let (token, _) = Any::from_ber(response.data).unwrap();
    for (input, kind) in [(GM, "response"), (token, "token")] {
        let doc = stamp(input);
        assert_eq!(doc.kind, kind);
        assert_eq!(doc.signed_data_oid, Some("1.2.156.10197.6.1.4.2.2"));
        assert_eq!(doc.signature.as_deref(), Some("SM2"));
        assert_eq!(doc.signer_digest.as_deref(), Some("SM3"));
        assert_eq!(
            doc.hash,
            calculate("SM3", Original::Text("abc".into())).unwrap()
        );
        assert_eq!(STANDARD.decode(&doc.der_base64).unwrap(), input);
        let pasted = parse_text(&doc.der_base64, "clip").timestamps.remove(0);
        assert_eq!(pasted.fingerprint_sha256, doc.fingerprint_sha256);
        assert!(
            pasted
                .verification
                .checks
                .iter()
                .any(|c| c.name == "令牌签名" && c.status == "pass")
        );
    }
    assert_eq!(stamp(SM2).signed_data_oid, Some("1.2.840.113549.1.7.2"));
    assert_ne!(stamp(SM2).fingerprint_sha256, stamp(GM).fingerprint_sha256);
}

#[test]
fn distinguishes_rejection_truncation_and_token() {
    let rejection = stamp(&[0x30, 5, 0x30, 3, 2, 1, 2]);
    assert_eq!(rejection.status, Some(2));
    assert!(rejection.gen_time.is_none());
    assert!(
        parse_input(&[0x30, 5, 0x30, 3, 2, 1, 0], "bad")
            .timestamps
            .is_empty()
    );
    for end in [0, 1, 2, 16, RSA.len() - 1] {
        let report = parse_input(&RSA[..end], "broken");
        assert!(!report.issues.is_empty());
        assert!(report.timestamps.is_empty());
    }
    let token = &SM2[9..];
    assert_eq!(stamp(token).kind, "token");
    let mut ber = vec![0x30, 0x80];
    ber.extend_from_slice(&token[4..]);
    ber.extend_from_slice(&[0, 0]);
    assert!(
        stamp(&ber)
            .verification
            .checks
            .iter()
            .any(|c| c.name == "令牌签名" && c.status == "pass")
    );
}

#[test]
fn distinguishes_document_and_signature_value_imprints() {
    let document = include_bytes!("../../../Samples/timestamps/document.pdf");
    let signature = include_bytes!("../../../Samples/timestamps/signature.pdf");
    for (data, kind) in [
        (document.as_slice(), "文档时间戳"),
        (signature.as_slice(), "签名值时间戳"),
    ] {
        let doc = stamp(data);
        assert_eq!(doc.kind, "token");
        let pdf = doc.pdf.unwrap();
        assert_eq!(pdf.kind, kind);
        assert!(pdf.matches);
        assert_eq!(pdf.revision_bytes, data.len());
        assert_eq!(
            stamp(&STANDARD.decode(doc.der_base64).unwrap()).serial,
            doc.serial
        );
        let index = data.windows(6).position(|s| s == b"(Demo)").unwrap() + 1;
        let mut changed = data.to_vec();
        changed[index] = b'X';
        // 文本变动影响文档戳。签名值戳仅覆盖 CMS 签名值，不能声称 PDF 内容通过验证。
        assert_eq!(stamp(&changed).pdf.unwrap().matches, kind == "签名值时间戳");
        let offset = data
            .windows(14)
            .position(|s| s == b"/ByteRange [0 ")
            .unwrap();
        changed[offset + 14] = b'9';
        let result = parse_input(&changed, "broken.pdf");
        assert!(result.timestamps.is_empty());
        assert!(!result.issues.is_empty());
    }
}
