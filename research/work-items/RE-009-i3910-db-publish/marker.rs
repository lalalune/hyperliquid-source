//! The second tracked call forwards the caller's Location in r8.
use crate::fu::{is_dir, is_file, write_bytes_to_file};
use anyhow::{anyhow, Result};
use std::path::Path;

include!("parent.rs");

#[track_caller]
#[inline(never)]
pub fn touch(path: &str) -> Result<()> {
    if is_file(path) {
        return Ok(());
    }
    ensure_dirs(path)?;
    write_bytes_to_file(&[], path)
}
