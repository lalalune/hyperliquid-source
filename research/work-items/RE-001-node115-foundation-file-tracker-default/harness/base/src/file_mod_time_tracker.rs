//! Rebuild of node 115 FDEs 0x57d25e0 (load a tracked config file from a path, carried over from
//! RE-015-node115-file-tracker-load-config) and 0x57d2200 (load or fall back to a default value).
use crate::build_mode::build_mode;
use crate::file_reader::{read_from_file, Loadable};
use crate::time::modified_time;
use chrono::{DateTime, FixedOffset, NaiveDateTime};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Field order as recovered for the node_config.json watcher (RE-015-node115-node-config-watcher).
/// The word at +0x78 holds the last load error: 0x57d2200 stores the loader's error there.
pub struct FileModTimeTracker<T> {
    pub path: String,
    pub value: T,
    pub interval_secs: f64,
    pub last_check: Option<DateTime<FixedOffset>>,
    pub error: Option<anyhow::Error>,
    pub mtime: NaiveDateTime,
}

/// The 72-byte value. Its out-of-line drop (node 0x57e2bd0) frees a 4-byte-element vector at +0x10
/// and then a BTreeSet whose leaf holds 11 four-byte keys and no values at +0x28. Word 0 is a two-state tag.
/// The three bytes at +0x40..+0x42 are 1, 0 and the caller's chain byte in the default value.
pub struct IpConfig {
    pub ips: Vec<Ipv4Addr>,
    pub set: BTreeSet<Ipv4Addr>,
    pub on: bool,
    pub off: bool,
    pub chain: u8,
    pub limit: Option<u64>,
}

impl IpConfig {
    /// The default value written by 0x57d2200 on both fallback routes.
    #[inline]
    pub fn empty(chain: u8) -> Self {
        IpConfig { ips: Vec::new(), set: BTreeSet::new(), on: true, chain, limit: None, off: false }
    }
}

impl Loadable for IpConfig {
    fn parse(s: String, tag: u64) -> anyhow::Result<Self> {
        let n = s.len() as u64 + tag;
        if n == 3 {
            anyhow::bail!("bad")
        }
        Ok(IpConfig { limit: Some(n), ips: vec![Ipv4Addr::from(n as u32)], set: BTreeSet::from([Ipv4Addr::from(tag as u32)]), on: n == 4, off: n == 5, chain: n as u8 })
    }
}

/// Node 0x57d25e0. The rebinding of path is what makes the String fields load into registers at entry.
#[inline(never)]
pub(crate) fn load_ip_config(path: String, tag: u64) -> anyhow::Result<FileModTimeTracker<IpConfig>> {
    let path = path;
    let mtime = modified_time(&path)?;
    let value = read_from_file::<IpConfig>(&path, tag)?;
    build_mode();
    Ok(FileModTimeTracker { path, value, interval_secs: 5.0, last_check: None, error: None, mtime })
}
