#![forbid(unsafe_code)]
use serde::Deserialize;
use std::fs;
use std::sync::LazyLock;
use crate::aws_name::{read_aws_name_fallback, AwsName};

#[derive(Debug)]
pub struct StaticConfig {
    pub home_dir: String,
    pub cham_dir: String,
    pub code_dir: String,
    pub aws_name: AwsName,
}

mod file_repr {
    use super::*;
    #[derive(Deserialize)]
    pub struct StaticConfig { #[serde(default = "read_aws_name_fallback")] pub aws_name: AwsName }
}
#[inline(never)]
pub fn new_static_config() -> StaticConfig {
    let home = home_dir();
    let cham = cham_dir(&home);
        assert!(fs::metadata(&cham).map(|m| m.is_dir()).unwrap_or(false), "cham_dir does not exist: {cham}");
    let code = format!("{cham}/code");
    let aws_name = read_aws_name(&code);
    StaticConfig { home_dir: home, cham_dir: cham, code_dir: code, aws_name }
}

pub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(new_static_config);

#[inline(never)]
pub fn home_dir() -> String {
    fn inner() -> Option<String> {
        #[allow(deprecated)]
        let p = std::env::home_dir()?;
        Some(p.to_str()?.to_string())
    }
    inner().unwrap_or_default()
}

#[inline(never)]
pub fn read_aws_name(code_dir: &str) -> AwsName {
    let path = format!("{code_dir}/static_config");
    fs::read_to_string(&path)
        .ok()
        .and_then(|c| serde_json::from_str::<file_repr::StaticConfig>(&c).ok())
        .map(|cfg| cfg.aws_name)
        .unwrap_or(AwsName::NvTestnet)
}

#[inline(never)]
pub fn cham_dir(home_dir: &str) -> String {
    let cham = format!("{home_dir}/cham");
    if fs::metadata(&cham).map(|m| m.is_dir()).unwrap_or(false) {
        cham
    } else {
        let hl = format!("{home_dir}/hl");
        if !fs::metadata(&hl).map(|m| m.is_dir()).unwrap_or(false) {
            fs::create_dir_all(&hl).unwrap_or_else(|err| {
                panic!("could not create {hl}: {err}");
            });
        }
        hl
    }
}
