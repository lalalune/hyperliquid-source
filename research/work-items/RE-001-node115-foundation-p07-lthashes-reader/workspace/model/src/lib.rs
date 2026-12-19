//! node115-base's generic document reader (base/src/u.rs) as net-utils
//! instantiates it for the IP limiter alert configuration (node 0x47735e0).
use anyhow::anyhow;
use boundary::{LimitedDisplay, expand, is_file};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::fs;

#[derive(Debug, Deserialize, Serialize)]
pub struct AlertConfig {
    pub bucket_limit_mult_threshold: u64,
}

/// Expand the path (GOT 0x1500c10), require a regular file (GOT 0x1500d20),
/// then decode MessagePack for an ASCII case-insensitive .rmp extension and
/// JSON otherwise. Every diagnostic carries the expanded path. The caller's
/// Location (third argument at 0x477dffa) is never read.
#[inline(never)]
#[track_caller]
pub fn read_from_file<T: DeserializeOwned>(path: &str) -> anyhow::Result<T> {
    let path = expand(path);
    if !is_file(&path) {
        let message = format!("{}", LimitedDisplay(format_args!("missing file: {path}")));
        return Err(anyhow::Error::msg(message));
    }
    if is_rmp(&path) {
        let bytes = fs::read(&path).map_err(|err| anyhow!("read: {path}: {err}"))?;
        let value = rmp_from_slice(&bytes).map_err(|err| anyhow!("rmp_from_slice: {path}: {err}"))?;
        Ok(value)
    } else {
        let text = fs::read_to_string(&path).map_err(|err| anyhow!("read_to_string: {path}: {err}"))?;
        let value: T = serde_json::from_str(&text)
            .map_err(|err| anyhow!("serde_json::from_str: {path}: {err}"))?;
        Ok(value)
    }
}

/// The comparison is the out-of-line OsStr::eq_ignore_ascii_case::<&str>
/// (node 0x159fca0, called directly), shared with other extension checks.
fn is_rmp(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rmp"))
}

/// The decoder record at 0x4773844 stores depth 32 (word 0x20 at +0x22).
fn rmp_from_slice<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, rmp_serde::decode::Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(bytes);
    decoder.set_max_depth(32);
    T::deserialize(&mut decoder)
}

/// MultiplierStore::load of the IP config file: the reader's only caller.
#[inline(never)]
pub fn load(path: &str) -> anyhow::Result<u64> {
    read_from_file::<AlertConfig>(path).map(|config| config.bucket_limit_mult_threshold)
}

/// Other users of the shared comparison, in separate units, so the
/// instance is not a single-use local that the inliner absorbs.
pub mod ext_a {
    #[inline(never)]
    pub fn is(path: &str) -> bool {
        std::path::Path::new(path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    }
}

pub mod ext_b {
    #[inline(never)]
    pub fn is(path: &str) -> bool {
        std::path::Path::new(path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("lz4"))
    }
}

pub mod ext_c {
    #[inline(never)]
    pub fn is(path: &str) -> bool {
        std::path::Path::new(path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("rmp"))
    }
}

/// write_config converts io::Error into anyhow with the question mark (mv via
/// Command::output). In the node the reader's closures share one
/// drop_in_place::<io::Error> (0x4775060) with the anyhow vtables of io::Error
/// (0x6496808, 0x6496828), so the drop takes a pointer.
#[inline(never)]
pub fn io_into_anyhow<T: From<u64>>(path: &str) -> anyhow::Result<T> {
    Ok(T::from(std::fs::metadata(path)?.len()))
}

#[inline(never)]
pub fn write_default(path: &str) -> anyhow::Result<u64> {
    io_into_anyhow::<u64>(path)
}

/// Other serde_json and rmp_serde users of the unit.
#[inline(never)]
pub fn other_json(text: &str) -> Option<(Vec<u64>, Vec<String>, std::collections::BTreeMap<String, f64>)> {
    serde_json::from_str(text).ok()
}

#[inline(never)]
pub fn other_rmp(bytes: &[u8]) -> Option<(Vec<u64>, Vec<String>, std::collections::BTreeMap<String, f64>)> {
    rmp_serde::from_slice(bytes).ok()
}
