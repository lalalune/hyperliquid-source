use std::fs;
use std::sync::LazyLock;
use crate::aws_name::{read_aws_name_fallback, AwsName};
#[cfg(not(feature = "node-json"))]
use crate::json_text::from_str;
#[cfg(feature = "node-json")] use serde_json::from_str;

/// 0x49-byte payload of `STATIC_CONFIG`: strings at +0x00, +0x18, +0x30 and the name at +0x48.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticConfig { pub home_dir: String, pub cham_dir: String, pub code_dir: String, pub aws_name: AwsName }

/// File form. A missing name reaches `0x1773fd0` from inside the derived visitor `0x17771b0`.
pub mod file_repr {
    #[cfg_attr(feature = "node-json", derive(serde::Deserialize))]
    pub struct StaticConfig { #[cfg_attr(feature = "node-json", serde(default = "super::read_aws_name_fallback"))] pub aws_name: super::AwsName }
}

/// Lazy cell at `0x64f06c0`. The closure with `new` inlined is its initializer at `0x17785f0`.
pub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(|| StaticConfig::new());
impl StaticConfig {
    #[inline] fn new() -> Self {
        let home_dir = home_dir();
        let cham_dir = cham_dir(&home_dir);
        assert!(fs::metadata(&cham_dir).map(|m| m.is_dir()).unwrap_or(false), "cham_dir does not exist: {cham_dir}");
        let code_dir = format!("{cham_dir}/code");
        let aws_name = read_conf(&code_dir);
        Self { home_dir, cham_dir, code_dir, aws_name }
    }
}

/// Home directory (`0x17782e0`), empty when absent or not UTF-8.
#[inline(never)]
pub fn home_dir() -> String {
    fn inner() -> Option<String> {
        #[allow(deprecated)]
        let p = std::env::home_dir()?;
        Some(p.to_str()?.to_string())
    }
    inner().unwrap_or_default()
}

/// Read `{code_dir}/static_config` (`0x17783e0`). Read and parse errors select `NvTestnet`.
/// The node name of this function is unknown; its symbol sorts after `home_dir`.
#[inline(never)]
pub fn read_conf(code_dir: &str) -> AwsName {
    let path = format!("{code_dir}/static_config");
    fs::read_to_string(&path).ok().and_then(|c| from_str::<file_repr::StaticConfig>(&c).ok())
        .map(|cfg| cfg.aws_name).unwrap_or(AwsName::NvTestnet)
}

/// Select `{home_dir}/cham`, or create and select `{home_dir}/hl` (`0x17780c0`, `0x1778270`).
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

/// Factor selector at node #115 0x15474d0. The enum bounds the table index.
#[inline(never)]
pub fn scheduled_factor() -> f64 {
    STATIC_CONFIG.aws_name.scheduled_factor()
}

/// Pair returned by 0x1568d80. The second value is clear for both scratch names.
#[inline(never)]
pub fn scratch_name_pair() -> (u8, bool) {
    STATIC_CONFIG.aws_name.scratch_name_pair()
}
