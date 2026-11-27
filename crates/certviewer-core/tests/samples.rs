use certviewer_core::{
    CertificateRole, Document, DocumentKind, asn1_tree, parse_input, parse_text,
};

const SIGN: &[u8] = include_bytes!("../../../Samples/user-sign.pem");
const ENCRYPTION: &[u8] = include_bytes!("../../../Samples/user-enc.pem");
const ROOT: &[u8] = include_bytes!("../../../Samples/ca.pem");
const CRL: &[u8] = include_bytes!("../../../Samples/demo.crl");
const PKCS7: &[u8] = include_bytes!("../../../Samples/chain.p7b");
const RSA: &[u8] = include_bytes!("../../../Samples/rsa-test.pem");
const ECDSA: &[u8] = include_bytes!("../../../Samples/ecdsa-test.pem");

fn only_document(bytes: &[u8]) -> Document {
    let mut report = parse_input(bytes, "sample");
    assert!(
        report.issues.is_empty(),
        "{} items failed",
        report.issues.len()
    );
    assert_eq!(report.documents.len(), 1);
    report.documents.remove(0)
}

#[test]
fn keeps_sm2_public_key_curve_and_different_pair_roles() {
    let sign = only_document(SIGN);
    let encryption = only_document(ENCRYPTION);
    let root = only_document(ROOT);
    assert_eq!(sign.role, Some(CertificateRole::Signature));
    assert_eq!(encryption.role, Some(CertificateRole::Encryption));
    assert_eq!(root.role, Some(CertificateRole::Ca));
    assert_eq!(sign.signature_algorithm.name, "SM3withSM2");
    let sign_key = sign.public_key.unwrap();
    assert_eq!(sign_key.algorithm.name, "SM2");
    assert_eq!(sign_key.curve.unwrap().oid, "1.2.156.10197.1.301");
    assert_ne!(
        sign_key.fingerprint_sha256,
        encryption.public_key.unwrap().fingerprint_sha256
    );
}

#[test]
fn opens_crl_and_extracts_all_certificate_package_entries() {
    let crl = only_document(CRL);
    assert!(crl.kind == DocumentKind::Crl);
    assert_eq!(crl.revoked_count, 1);
    let package = parse_input(PKCS7, "chain.p7b");
    assert!(package.issues.is_empty());
    assert_eq!(package.documents.len(), 3);
    assert!(
        package
            .documents
            .iter()
            .any(|cert| cert.fingerprint_sha256 == only_document(SIGN).fingerprint_sha256)
    );
}

#[test]
fn general_certificates_use_only_x509_structure_rules() {
    let rsa = only_document(RSA);
    let ec = only_document(ECDSA);
    assert_eq!(rsa.public_key.unwrap().algorithm.name, "RSA");
    assert_eq!(ec.public_key.unwrap().algorithm.name, "EC");
    for cert in [rsa.checks, ec.checks] {
        assert!(
            cert.iter()
                .all(|check| check.reference.starts_with("RFC 5280"))
        );
    }
}

#[test]
fn keeps_the_good_pem_objects_and_reports_other_blocks() {
    let mut pem = String::from_utf8_lossy(SIGN).replace('\n', "\r\n");
    pem.push_str(
        "\r\n-----BEGIN CERTIFICATE-----\r\ninvalid-base64\r\n-----END CERTIFICATE-----\r\n",
    );
    pem.push_str(&String::from_utf8_lossy(ENCRYPTION));
    let report = parse_input(pem.as_bytes(), "batch.pem");
    assert_eq!(report.documents.len(), 2);
    assert_eq!(report.issues.len(), 1);
    assert_eq!(report.issues[0].index, Some(2));
    assert_eq!(report.documents[1].index, 3);
}

#[test]
fn clipboard_and_asn1_view_keep_original_der() {
    let cert = only_document(SIGN);
    let report = parse_text(&cert.der_base64, "clipboard");
    assert_eq!(
        report.documents[0].fingerprint_sha256,
        cert.fingerprint_sha256
    );
    let tree = asn1_tree(&cert.der_base64).unwrap();
    assert_eq!(tree.label, "SEQUENCE");
    assert_eq!(tree.offset, 0);
    assert_eq!(tree.children.len(), 3);
    assert_eq!(tree.children[0].offset, tree.header_bytes);
}
