//! Rebuild of node 115 FDE 0x57d25e0: construct a tracked config file from a path.
use crate::build_mode::build_mode;
use crate::file_reader::{read_from_file, Loadable};
use crate::time::modified_time;
use chrono::{DateTime, FixedOffset, NaiveDateTime};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Field order as recovered for the node_config.json watcher (RE-015-node115-node-config-watcher).
pub struct FileModTimeTracker<T> {
    pub path: String,
    pub value: T,
    pub interval_secs: f64,
    pub last_check: Option<DateTime<FixedOffset>>,
    pub reloads: u64,
    pub mtime: NaiveDateTime,
}

/// The 72-byte value. Its out-of-line drop (node 0x57e2bd0) frees a 4-byte-element vector at +0x10
/// and then a BTreeSet whose leaf holds 11 four-byte keys and no values at +0x28. Word 0 is a two-state tag.
pub struct IpConfig {
    pub limit: Option<u64>,
    pub ips: Vec<Ipv4Addr>,
    pub set: BTreeSet<Ipv4Addr>,
    pub extra: u64,
}

impl Loadable for IpConfig {
    fn parse(s: String, tag: u64) -> anyhow::Result<Self> {
        let n = s.len() as u64 + tag;
        if n == 3 {
            anyhow::bail!("bad")
        }
        Ok(IpConfig { limit: Some(n), ips: vec![Ipv4Addr::from(n as u32)], set: BTreeSet::from([Ipv4Addr::from(tag as u32)]), extra: n })
    }
}

/// Node 0x57d25e0. The rebinding of path is what makes the String fields load into registers at entry.
#[inline(never)]
pub fn load_ip_config(path: String, tag: u64) -> anyhow::Result<FileModTimeTracker<IpConfig>> {
    let path = path;
    let mtime = modified_time(&path)?;
    let value = read_from_file::<IpConfig>(&path, tag)?;
    build_mode();
    Ok(FileModTimeTracker { path, value, interval_secs: 5.0, last_check: None, reloads: 0, mtime })
}
