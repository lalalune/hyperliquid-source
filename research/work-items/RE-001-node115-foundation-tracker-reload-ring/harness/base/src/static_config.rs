//! Layout stand-in for global-constants STATIC_CONFIG (node 0x64f06c0): three strings and the AwsName byte.
use std::sync::LazyLock;

pub struct StaticConfig {
    pub home_dir: String,
    pub cham_dir: String,
    pub code_dir: String,
    pub aws_name: u8,
}

pub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(|| {
    let home_dir = std::hint::black_box(String::new());
    let cham_dir = format!("{home_dir}/hl");
    let code_dir = format!("{cham_dir}/code");
    StaticConfig { home_dir, cham_dir, code_dir, aws_name: 0 }
});

/// {cham_dir}/file_mod_time_tracker/{NAME}.json, created when missing.
pub fn tracked_path<T: crate::file_mod_time_tracker::Tracked>() -> crate::file_mod_time_tracker::TrackedPath {
    const SUFFIX: &str = "";
    crate::file_mod_time_tracker::TrackedPath {
        path: format!("{}{}/file_mod_time_tracker/{}.json", STATIC_CONFIG.cham_dir, SUFFIX, T::NAME),
        create: true,
    }
}
