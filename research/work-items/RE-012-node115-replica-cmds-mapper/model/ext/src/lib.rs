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

/// Stand-in for the file listing 0x15021d0 (GOT 0x64e09d0).
#[inline(never)]
pub fn list_files(path: &str) -> anyhow::Result<BTreeSet<String>> {
    if black_box(path.len()) == 0 {
        anyhow::bail!("bad path");
    }
    let mut s = BTreeSet::new();
    s.insert(black_box(String::from(path)));
    Ok(s)
}

/// Stand-in for the line count 0x1500e50 (GOT 0x64e0958).
#[track_caller]
#[inline(never)]
pub fn line_count(path: &str) -> anyhow::Result<u64> {
    let loc = std::panic::Location::caller();
    if black_box(path.len()) == 0 {
        anyhow::bail!("bad path {}", loc);
    }
    Ok(black_box(path.len() as u64))
}

/// Suffix of compressed replica files.
pub static LZ4_EXT: &str = ".lz4";
