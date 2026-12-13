#![forbid(unsafe_code)]
use std::collections::BTreeSet;

#[track_caller]
#[inline(never)]
pub fn directories(dir: &str) -> anyhow::Result<BTreeSet<String>> {
    let entries = std::fs::read_dir(dir)?;
    Ok(entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .filter_map(|p| p.into_os_string().into_string().ok())
        .collect())
}

#[inline(never)]
pub fn canonical(names: BTreeSet<String>, dir: &str, suffix: &str) -> Vec<String> {
    let mut heights: Vec<u64> = names
        .into_iter()
        .filter_map(|path| path.rsplit('/').next()?.strip_suffix(suffix)?.parse().ok())
        .collect();
    heights.sort_unstable();
    heights
        .into_iter()
        .map(|height| format!("{dir}/{height}{suffix}"))
        .collect()
}

#[inline(never)]
pub fn marker(shard: node115_db::rocks_db::RocksDbShard, path: &str) -> String {
    let name = shard.to_string();
    let root = path;
    format!("{root}/CHECKPOINT_COMPLETE_{}", name.to_uppercase())
}
