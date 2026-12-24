use crate::{opaque, Error};
use std::{collections::BTreeSet, hint::black_box, path::Path, sync::LazyLock};

/// Stand-in for 0x1500a60.
#[inline(never)]
pub fn is_dir(path: &str) -> bool {
    unsafe { opaque(path.as_ptr()) };
    black_box(path.len()) == 3
}

/// Stand-in for 0x15021d0.
#[inline(never)]
pub fn ls_files(path: &str) -> Result<BTreeSet<String>, Error> {
    unsafe { opaque(path.as_ptr()) };
    if black_box(path.len()) == 4 {
        Err(anyhow::anyhow!("no"))
    } else {
        Ok(path.split('/').map(str::to_owned).collect())
    }
}

/// Stand-in for 0x15623e0.
#[inline(never)]
pub fn numeric_paths(paths: BTreeSet<String>, dir: &str, suffix: Option<&str>) -> Vec<String> {
    unsafe { opaque(dir.as_ptr()) };
    black_box(suffix);
    paths.into_iter().collect()
}

/// Stand-in for the lazy value at 0x64f01c0, which describes the program arguments.
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect());

/// Stand-in for 0x1502b80. Public, as #115 calls it through the GOT.
#[inline(never)]
pub fn remove_file_if_exists(path: &str) -> Result<bool, Error> {
    unsafe { opaque(path.as_ptr()) };
    if black_box(path.len()) == 4 {
        return Err(anyhow::anyhow!("no"));
    }
    Ok(black_box(path.len()) == 5)
}

/// Forces the arguments, whose value is not used, and removes a file.
pub fn remove_file(path: &str) -> Result<bool, Error> {
    LazyLock::force(&ARGUMENTS);
    remove_file_if_exists(path)
}

fn parent<P: AsRef<Path> + ?Sized>(path: &P) -> Option<&str> {
    path.as_ref().parent()?.to_str()
}

/// The directory of a path, or the whole path if it has none in UTF-8.
pub fn parent_dir<P: AsRef<str> + AsRef<Path> + ?Sized>(path: &P) -> &str {
    parent(path).unwrap_or_else(|| path.as_ref())
}
