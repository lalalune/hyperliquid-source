// MIT. Combine the published standalone RE-009-node115-checkpoint-listing
// iterator with the project's actual numeric path implementation.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

#[path = "../../src/node115-base/src/numeric_paths.rs"]
mod numeric;
pub use numeric::numeric_paths as canonical;

fn entries(dir: &str) -> anyhow::Result<BTreeSet<(String, bool)>> {
    let entries = std::fs::read_dir(dir)?;
    Ok(entries
        .filter_map(|entry| {
            let _directory = &dir;
            let entry = entry.ok()?;
            let path = entry.path();
            let is_dir = path.is_dir();
            Some((path.to_str()?.to_string(), is_dir))
        })
        .collect())
}

#[track_caller]
#[inline(never)]
pub fn directories(dir: &str) -> anyhow::Result<BTreeSet<String>> {
    Ok(entries(dir)?
        .into_iter()
        .filter(|row| row.1)
        .map(|row| row.0)
        .collect())
}

#[track_caller]
#[inline(never)]
pub fn non_directories(dir: &str) -> anyhow::Result<BTreeSet<String>> {
    Ok(entries(dir)?
        .into_iter()
        .filter(|row| !row.1)
        .map(|row| row.0)
        .collect())
}

#[inline(never)]
pub fn add_row(rows: &mut Vec<(String, u64)>, path: String, height: u64) {
    rows.push((path, height));
}
