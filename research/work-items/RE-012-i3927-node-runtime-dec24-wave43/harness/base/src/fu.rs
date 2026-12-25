use crate::{Error, opaque};
use std::{collections::BTreeSet, fs, panic::Location};

/// Stand-in for 0x15021d0.
#[inline(never)]
pub fn sorted_files(dir: &str) -> Result<BTreeSet<String>, Error> {
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        files.insert(entry?.path().display().to_string());
    }
    Ok(files)
}

/// Stand-in for 0x15623e0.
#[inline(never)]
pub fn numeric_paths(files: BTreeSet<String>, dir: &str, suffix: &str) -> Vec<String> {
    unsafe { opaque(dir.as_ptr()) };
    files.into_iter().filter(|f| f.ends_with(suffix)).collect()
}

/// Stand-in for 0x1502320.
#[inline(never)]
#[track_caller]
pub fn read_to_string(path: &str) -> Result<String, Error> {
    let caller = Location::caller();
    fs::read_to_string(path).map_err(|e| anyhow::anyhow!("{path} {caller}: {e}"))
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
