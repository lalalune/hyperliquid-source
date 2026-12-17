//! Candidate rebuild of node #115 FDE 0x2c7ee90 (613 B): the node_config.json file watcher constructor.
//! PARTIAL: same instruction stream as the node up to the path String stack slot and landing-pad block order.
use std::sync::LazyLock;

use chrono::NaiveDateTime;

use crate::loader::{load, NodeConfig};

/// Node layout (stores at 0x2c7efc3..0x2c7f01a): path +0x00, value +0x18, interval +0x50, last_check +0x58
/// (16 B, None = dword 0), reloads +0x68, mtime +0x70.
pub struct FileWatcher<T> {
    pub path: String,
    pub value: T,
    pub interval_secs: f64,
    pub last_check: Option<chrono::DateTime<chrono::FixedOffset>>,
    pub reloads: u64,
    pub mtime: NaiveDateTime,
}

pub struct NodeConfigWatcher;

impl NodeConfigWatcher {
    #[inline(never)]
    pub fn new(tag: u64) -> anyhow::Result<FileWatcher<NodeConfig>> {
        match format!("{}/hyperliquid_data/node_config.json", global_constants::STATIC_CONFIG.cham_dir) {
            path => {
                let mtime = modtime::modified_time(&path)?;
                let value = load::<NodeConfig>(&path, tag)?;
                build_mode();
                Ok(FileWatcher { path, value, interval_secs: 5.0, last_check: None, reloads: 0, mtime })
            }
        }
    }
}

/// Stand-in for the base build-mode LazyLock (node cell 0x64f01c0, state dword 0x64f01d8); only the force is modelled.
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

#[inline]
pub fn build_mode() -> &'static str {
    &BUILD_MODE
}
