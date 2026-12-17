//! Variant genref of the node #115 0x2c7ee90 candidate (see ../README.md). Copied over harness/app/src/node_config.rs by ../variants.py.
use std::sync::LazyLock;

use chrono::NaiveDateTime;

use crate::loader::{load, NodeConfig};

pub struct FileWatcher<T> { pub path: String, pub value: T, pub interval_secs: f64, pub last_check: Option<chrono::DateTime<chrono::FixedOffset>>, pub reloads: u64, pub mtime: NaiveDateTime }
impl<T: crate::loader::Loadable> FileWatcher<T> {
    pub fn new(path: &str, tag: u64) -> anyhow::Result<Self> {
        let mtime = modtime::modified_time(path)?;
        let value = load::<T>(path, tag)?;
        build_mode();
        Ok(Self { path: path.to_string(), value, interval_secs: 5.0, last_check: None, reloads: 0, mtime })
    }
}
pub struct NodeConfigWatcher;
impl NodeConfigWatcher {
    #[inline(never)]
    pub fn new(tag: u64) -> anyhow::Result<FileWatcher<NodeConfig>> {
        let path = format!("{}/hyperliquid_data/node_config.json", global_constants::STATIC_CONFIG.cham_dir);
        FileWatcher::new(&path, tag)
    }
}

static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

#[inline]
pub fn build_mode() -> &'static str {
    &BUILD_MODE
}
