#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod online;
mod stamp_commands;

use certviewer_core::{ImportResult, Node};
use std::path::Path;

const MAX_FILES_PER_IMPORT: usize = 12;

#[tauri::command]
async fn import_files(paths: Vec<String>) -> Result<ImportResult, String> {
    if paths.len() > MAX_FILES_PER_IMPORT {
        return Err("一次最多打开 12 个文件".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let mut result = ImportResult::default();
        for path in paths {
            result.append(certviewer_core::read_file(Path::new(&path)));
        }
        result
    })
    .await
    .map_err(|error| format!("导入任务失败：{error}"))
}

#[tauri::command]
async fn import_clipboard(text: String) -> Result<ImportResult, String> {
    tauri::async_runtime::spawn_blocking(move || certviewer_core::parse_text(&text, "剪贴板"))
        .await
        .map_err(|error| format!("导入任务失败：{error}"))
}

#[tauri::command]
fn import_examples() -> ImportResult {
    let mut result = certviewer_core::parse_input(
        include_bytes!("../../Samples/user-sign.pem"),
        "user-sign.pem",
    );
    result.append(certviewer_core::parse_input(
        include_bytes!("../../Samples/user-enc.pem"),
        "user-enc.pem",
    ));
    result
}

#[tauri::command]
async fn read_asn1(der_base64: String) -> Result<Node, String> {
    tauri::async_runtime::spawn_blocking(move || certviewer_core::asn1_tree(&der_base64))
        .await
        .map_err(|error| format!("ASN.1 解析任务失败：{error}"))?
}

#[tauri::command]
fn has_updater(app: tauri::AppHandle) -> bool {
    app.config().plugins.0.contains_key("updater")
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            // 只有注入更新配置的构建才注册更新插件。
            if app.config().plugins.0.contains_key("updater") {
                app.handle()
                    .plugin(tauri_plugin_updater::Builder::new().build())?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            stamp_commands::digest_original,
            stamp_commands::make_request,
            stamp_commands::verify_stamp,
            stamp_commands::tsa_request,
            stamp_commands::stamp_examples,
            stamp_commands::save_artifact,
            import_files,
            import_clipboard,
            import_examples,
            read_asn1,
            has_updater
        ])
        .run(tauri::generate_context!())
        .expect("CertViewer 启动失败");
}
