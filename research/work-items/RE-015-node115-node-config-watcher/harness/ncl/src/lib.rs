//! Lib-crate candidate rebuild of node 115 FDEs 0x2c7ee90 (node_config.json watcher) and 0x2c7f100
//! (firewall_ips watcher). PARTIAL: see README section Lib-crate harness. Scored by libcrate.py.
use std::sync::LazyLock;
use chrono::NaiveDateTime;
use loader::load;
pub use loader::{Loadable, NodeConfig};
mod loader;
use modtime;

pub struct FileWatcher<T> { pub path: String, pub value: T, pub interval_secs: f64, pub last_check: Option<chrono::DateTime<chrono::FixedOffset>>, pub reloads: u64, pub mtime: NaiveDateTime }
pub struct NodeConfigWatcher;
impl NodeConfigWatcher {
    #[inline(never)]
    pub fn new(tag: u64) -> anyhow::Result<FileWatcher<NodeConfig>> {
match format!("{}/hyperliquid_data/node_config.json", global_constants::STATIC_CONFIG.cham_dir) { path => { let mtime = modtime::modified_time(&path)?; let value = load::<NodeConfig>(&path, tag)?; build_mode(); Ok(FileWatcher { path, value, interval_secs: 5.0, last_check: None, reloads: 0, mtime }) } }
    }
}

pub mod firewall {
use super::*;
pub enum FirewallIps { Queue(std::collections::VecDeque<(u64, String, u64, u64)>), Map(std::collections::BTreeMap<u64, String>) }
impl Loadable for FirewallIps {
    fn parse(s: String, tag: u64) -> anyhow::Result<Self> {
        if s.len() as u64 == tag { anyhow::bail!("bad") }
        if tag == 9 { return Ok(FirewallIps::Map(std::collections::BTreeMap::from([(tag, s)]))) }
        Ok(FirewallIps::Queue(std::collections::VecDeque::from([(tag, s, 1, 2)])))
    }
}
const DATA_SUFFIX: &str = "";
const FIREWALL_IPS: &str = "firewall_ips";
pub struct FirewallWatcher;
impl FirewallWatcher {
    #[inline(never)]
    pub fn new(tag: u64) -> anyhow::Result<FileWatcher<FirewallIps>> {
let path = format!("{}{}/file_mod_time_tracker/{}.json", global_constants::STATIC_CONFIG.cham_dir, DATA_SUFFIX, FIREWALL_IPS); let mtime = modtime::modified_time(&path)?; let value = load::<FirewallIps>(&path, tag)?; build_mode(); Ok(FileWatcher { path, value, interval_secs: 5.0, last_check: None, reloads: 0, mtime })
    }
}
}
pub use firewall::FirewallWatcher;
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

#[inline]
pub(crate) fn build_mode() -> &'static str {
    &BUILD_MODE
}
