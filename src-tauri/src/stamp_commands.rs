use crate::online::{self, ServiceRequest, ServiceResponse};
use base64::{Engine, engine::general_purpose::STANDARD};
use certviewer_core::{
    ImportResult, parse_input,
    timestamp::{self, Original, Verification},
};
use tauri_plugin_dialog::DialogExt;

async fn run<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("后台任务异常，{e}"))?
}

#[tauri::command]
pub async fn digest_original(algorithm: String, source: Original) -> Result<String, String> {
    run(move || timestamp::calculate(&algorithm, source)).await
}

#[tauri::command]
pub async fn make_request(
    algorithm: String,
    hash: String,
    policy: String,
    nonce: bool,
    cert_req: bool,
) -> Result<ImportResult, String> {
    run(move || {
        let bytes = timestamp::request(&algorithm, &hash, &policy, nonce, cert_req)?;
        Ok(parse_input(&bytes, "本地生成.tsq"))
    })
    .await
}

#[tauri::command]
pub async fn verify_stamp(
    encoded: String,
    extra: Vec<String>,
    root: Option<String>,
) -> Result<Verification, String> {
    run(move || timestamp::verify_with(&encoded, &extra, root.as_deref())).await
}

#[tauri::command]
pub async fn tsa_request(params: ServiceRequest) -> Result<ServiceResponse, String> {
    run(move || online::call(params)).await
}

#[tauri::command]
pub fn stamp_examples() -> ImportResult {
    let mut result = ImportResult::default();
    for (name, data) in [
        (
            "rsa.tsq",
            include_bytes!("../../Samples/timestamps/rsa.tsq").as_slice(),
        ),
        (
            "rsa.tsr",
            include_bytes!("../../Samples/timestamps/rsa.tsr").as_slice(),
        ),
        (
            "rsa-root.pem",
            include_bytes!("../../Samples/timestamps/rsa-root.pem").as_slice(),
        ),
        (
            "sm2.tsq",
            include_bytes!("../../Samples/timestamps/sm2.tsq").as_slice(),
        ),
        (
            "sm2.tsr",
            include_bytes!("../../Samples/timestamps/sm2.tsr").as_slice(),
        ),
        (
            "sm2-root.pem",
            include_bytes!("../../Samples/timestamps/sm2-root.pem").as_slice(),
        ),
        (
            "gm.tsq",
            include_bytes!("../../Samples/timestamps/gm.tsq").as_slice(),
        ),
        (
            "gm.tsr",
            include_bytes!("../../Samples/timestamps/gm.tsr").as_slice(),
        ),
        (
            "gm-root.pem",
            include_bytes!("../../Samples/timestamps/gm-root.pem").as_slice(),
        ),
    ] {
        result.append(parse_input(data, name));
    }
    result
}

// 文件路径仅取自系统保存对话框，WebView 不能静默指定任意写入位置。
#[tauri::command]
pub async fn save_artifact(
    app: tauri::AppHandle,
    format: String,
    content: String,
) -> Result<bool, String> {
    run(move || {
        let (name, bytes) = match format.as_str() {
            "json" => (
                "timestamp-report",
                serde_json::to_vec_pretty(
                    &serde_json::from_str::<serde_json::Value>(&content)
                        .map_err(|_| "报告格式异常")?,
                )
                .map_err(|_| "无法生成报告")?,
            ),
            "tsq" | "tsr" | "tst" => (
                "timestamp",
                STANDARD.decode(content).map_err(|_| "时间戳编码无效")?,
            ),
            _ => return Err("不支持的导出格式".into()),
        };
        let Some(file) = app
            .dialog()
            .file()
            .add_filter(format.to_ascii_uppercase(), &[&format])
            .set_file_name(format!("{name}.{format}"))
            .blocking_save_file()
        else {
            return Ok(false);
        };
        let path = file.into_path().map_err(|_| "请选择本地保存位置")?;
        if !path
            .extension()
            .and_then(|v| v.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case(&format))
        {
            return Err(format!("请使用 .{format} 扩展名保存"));
        }
        std::fs::write(path, bytes).map_err(|e| format!("保存失败，{e}"))?;
        Ok(true)
    })
    .await
}
