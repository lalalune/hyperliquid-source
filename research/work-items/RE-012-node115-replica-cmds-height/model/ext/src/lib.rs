//! Stand-in for the storage listing 0x1501290 (called through GOT 0x64e0968) around startup.rs:364 (MIT).
use std::collections::BTreeSet;
use std::hint::black_box;

/// Directory listing: names under path, sorted.
#[track_caller]
#[inline(never)]
pub fn list_dir(path: &str) -> anyhow::Result<BTreeSet<String>> {
    let loc = std::panic::Location::caller();
    if black_box(path.len()) == 0 {
        anyhow::bail!("bad path {}", loc);
    }
    let mut s = BTreeSet::new();
    s.insert(black_box(String::from(path)));
    Ok(s)
}
