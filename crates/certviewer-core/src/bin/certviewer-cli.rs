use certviewer_core::{DocumentKind, ImportResult, read_file};
use std::{ffi::OsString, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let Some(mode) = arguments.next() else {
        print_usage();
        return ExitCode::from(2);
    };
    if mode == "--help" || mode == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if mode == "--version" {
        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("../../../../package.json"))
                .expect("invalid package.json");
        println!(
            "CertViewer {}",
            manifest["version"].as_str().expect("missing app version")
        );
        return ExitCode::SUCCESS;
    }
    let json = mode == "--json";
    let paths: Vec<OsString> = arguments.collect();
    if (!json && mode != "--dump") || paths.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    let mut had_error = false;
    for path in paths {
        let result = read_file(Path::new(&path));
        had_error |= !result.issues.is_empty();
        if json {
            println!(
                "{}",
                serde_json::to_string(&result).expect("serializable report")
            );
        } else {
            print_report(result);
        }
    }
    ExitCode::from(u8::from(had_error))
}

fn print_usage() {
    eprintln!("用法：certviewer-cli --dump|--json <文件>... | --version");
}

fn print_report(result: ImportResult) {
    for stamp in result.timestamps {
        println!(
            "=== {} · {} {} ===",
            stamp.source, stamp.kind, stamp.status_text
        );
        println!("{} {}", stamp.algorithm, stamp.hash);
        if let Some(at) = stamp.gen_time {
            println!("签发时间 {at}  流水号 {}", stamp.serial.unwrap_or_default());
        }
        if let Some(binding) = stamp.pdf {
            println!("{} 摘要匹配 {}", binding.kind, binding.matches);
        }
        for item in stamp.verification.checks {
            println!("  [{}] {} · {}", item.status, item.name, item.detail);
        }
    }
    for document in result.documents {
        let kind = match document.kind {
            DocumentKind::Certificate => "X.509 证书",
            DocumentKind::Crl => "CRL",
        };
        println!(
            "=== {} [{}] · {} v{} ===",
            document.source, document.index, kind, document.version
        );
        if let Some(subject) = &document.subject {
            println!("主体：{}", name(subject));
        }
        println!("颁发者：{}", name(&document.issuer));
        println!(
            "序列号或 CRL 编号：{}",
            document.serial.as_deref().unwrap_or("无")
        );
        println!(
            "签名算法：{} ({})",
            document.signature_algorithm.name, document.signature_algorithm.oid
        );
        if let Some(key) = &document.public_key {
            println!("公钥：{} ({})", key.algorithm.name, key.algorithm.oid);
        }
        println!(
            "时间：{} ~ {}",
            document.valid_from,
            document.valid_until.as_deref().unwrap_or("无")
        );
        println!("SHA-256：{}", document.fingerprint_sha256);
        if document.kind == DocumentKind::Crl {
            println!("吊销条目：{}", document.revoked_count);
        }
        for check in document.checks {
            let status = match check.status {
                certviewer_core::CheckStatus::Pass => "符合",
                certviewer_core::CheckStatus::Fail => "不符合",
                certviewer_core::CheckStatus::NotApplicable => "不适用",
            };
            println!(
                "  [{status}] {} · {} ({})",
                check.title, check.detail, check.reference
            );
        }
    }
    for issue in result.issues {
        eprintln!(
            "{}{}：{}",
            issue.source,
            issue
                .index
                .map(|index| format!(" [{index}]"))
                .unwrap_or_default(),
            issue.message
        );
    }
}

fn name(rdns: &[Vec<certviewer_core::NameAttribute>]) -> String {
    rdns.iter()
        .map(|rdn| {
            rdn.iter()
                .map(|item| format!("{}={}", item.name, item.value))
                .collect::<Vec<_>>()
                .join(" + ")
        })
        .collect::<Vec<_>>()
        .join(", ")
}
