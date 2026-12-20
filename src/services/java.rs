use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aqua::{
    DownloadManager, DownloadProgress, DownloadStage, JreBatch, JreProviderChain, JreVendor,
    parse_java_major_version,
};

use super::i18n;
use super::instances::load_settings_document;

pub const JRE_VERSIONS: [u8; 4] = [8, 17, 21, 25];
pub const DEFAULT_JRE_VENDORS: [&str; 4] = ["zulu", "temurin", "liberica", "graalvm"];

#[derive(Debug, Clone)]
pub struct JreInfo {
    pub version: u8,
    pub installed: bool,
    pub java_version: Option<String>,
    pub vendor: Option<String>,
    pub vulnerable: bool,
}

pub fn vendor_label(id: &str) -> String {
    match id {
        "zulu" | "temurin" | "liberica" | "graalvm" => {
            i18n::t(&format!("settings.java.vendors.{id}"))
        }
        _ => i18n::t("settings.java.providerAuto"),
    }
}

pub fn vendor_hint(id: &str) -> String {
    match id {
        "zulu" | "temurin" | "liberica" | "graalvm" => {
            i18n::t(&format!("settings.java.vendors.{id}Hint"))
        }
        _ => i18n::t("settings.java.providerAutoHint"),
    }
}

pub fn shared_dir() -> PathBuf {
    let doc = load_settings_document();
    if let Some(custom) = doc
        .get("custom_shared_dir")
        .and_then(serde_json::Value::as_str)
        .filter(|path| !path.is_empty())
    {
        let path = PathBuf::from(custom);
        if path.is_absolute() {
            return path;
        }
    }
    super::instances::cubic_home().join("shared")
}

pub fn runtime_dir(version: u8) -> PathBuf {
    shared_dir().join("runtimes").join(format!("jre{version}"))
}

pub fn runtime_binary(version: u8) -> PathBuf {
    runtime_dir(version).join("bin").join(java_binary_name())
}

fn java_binary_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "java.exe"
    } else {
        "java"
    }
}

pub fn detect_statuses() -> Vec<JreInfo> {
    JRE_VERSIONS.into_iter().map(detect_status).collect()
}

pub fn detect_status(version: u8) -> JreInfo {
    let binary = runtime_binary(version);
    if !binary.is_file() {
        return JreInfo {
            version,
            installed: false,
            java_version: None,
            vendor: None,
            vulnerable: false,
        };
    }
    let version_output = java_version_output(&binary);
    let java_version = version_output.as_deref().and_then(parse_java_version);
    let vendor = version_output
        .as_deref()
        .and_then(JreVendor::detect)
        .map(|vendor| vendor.id().to_string());
    let vulnerable = java_version
        .as_deref()
        .is_some_and(is_java_known_vulnerable);
    JreInfo {
        version,
        installed: true,
