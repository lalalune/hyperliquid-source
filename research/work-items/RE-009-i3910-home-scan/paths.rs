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
pub fn canonical(names: BTreeSet<String>, dir: &str, suffix: Option<&str>) -> Vec<String> {
    let suffix = suffix.unwrap_or_default();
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
pub fn add_row(rows: &mut Vec<(String, u64)>, path: String, height: u64) {
    rows.push((path, height))
}
