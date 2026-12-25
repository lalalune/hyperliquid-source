use crate::retry::sleep_retry;
use anyhow::Result;
pub use predicates::fu::{tmp_path, write_bytes_to_file};
pub use predicates::{ensure_directory, is_dir, is_file, remove_dir_if_dir};

fn parent_dir(path: &str) -> Option<&str> {
    std::path::Path::new(path).parent()?.to_str()
}

#[inline(always)]
pub fn ensure_dirs(path: &str) -> Result<()> {
    let mut parent = parent_dir(path);
    ensure_directory(parent.get_or_insert(path))
}

#[inline(never)]
#[cfg_attr(not(feature = "untracked"), track_caller)]
pub fn touch(path: &str) -> Result<()> {
    if is_file(path) {
        return Ok(());
    }
    ensure_dirs(path)?;
    write_bytes_to_file(&Vec::new(), path)
}

#[inline(always)]
pub fn publish_marker(path: &str) -> Result<()> {
    touch(path)
}

#[inline]
pub fn remove_dir(path: &str) -> Result<()> {
    sleep_retry(|| Ok(std::fs::remove_dir_all(path)?), "remove_dir", None)
}
