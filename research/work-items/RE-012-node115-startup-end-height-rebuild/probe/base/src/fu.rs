use crate::{opaque, Error};
use std::{collections::BTreeSet, hint::black_box, panic::Location, path::Path};

#[track_caller]
fn list(path: &str, dirs: bool) -> Result<BTreeSet<String>, Error> {
    unsafe { opaque(path.as_ptr()) };
    black_box(Location::caller());
    if black_box(dirs) {
        Err(anyhow::anyhow!("no"))
    } else {
        Ok(path.split('/').map(str::to_owned).collect())
    }
}

/// Stand-in for 0x1501290.
#[track_caller]
#[inline(never)]
pub fn ls_dirs(path: &str) -> Result<BTreeSet<String>, Error> {
    list(path, true)
}

/// Stand-in for 0x15021d0.
#[inline(never)]
pub fn ls_files(path: &str) -> Result<BTreeSet<String>, Error> {
    list(path, false)
}

/// Stand-in for 0x1500e50, which runs `wc -l`.
#[track_caller]
#[inline(never)]
pub fn line_count(path: &str) -> Result<u64, Error> {
    unsafe { opaque(path.as_ptr()) };
    black_box(Location::caller());
    Ok(black_box(path).trim().parse()?)
}

pub fn is_lz4(path: &str) -> bool {
    path.ends_with(".lz4")
}

pub fn file_name(path: &str) -> &str {
    Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or(path)
}
