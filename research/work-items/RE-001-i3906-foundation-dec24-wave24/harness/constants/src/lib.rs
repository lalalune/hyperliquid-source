//! Shared directories (cell 0x64f06c0). MIT.
use std::sync::LazyLock;

pub struct StaticConfig {
    pub home_dir: String,
    pub cham_dir: String,
    pub host: String,
    pub cores: u64,
}

pub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(|| {
    let home_dir = std::env::var("HOME").unwrap();
    StaticConfig { cham_dir: format!("{home_dir}/hl"), home_dir, host: String::new(), cores: 0 }
});
