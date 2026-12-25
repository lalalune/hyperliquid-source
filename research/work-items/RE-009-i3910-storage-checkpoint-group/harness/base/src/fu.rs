use crate::build_mode::arguments;
use crate::sh;
use crate::shell::Output;
use crate::sleep_retry::Duration;
use crate::static_config::STATIC_CONFIG;
use anyhow::{anyhow, Result};
use std::{collections::BTreeSet, ffi::OsStr, path::Path};

pub use crate::u::numeric_paths;

#[inline(never)]
pub fn is_file(path: &str) -> bool {
    if !Path::new(path).exists() {
        return false;
    }
    match std::fs::metadata(path) {
        Ok(m) => m.is_file(),
        Err(_e) => {
            let _ = arguments();
            false
        }
    }
}

#[inline(never)]
pub fn is_dir(path: &str) -> bool {
    if !Path::new(path).exists() {
        return false;
    }
    match std::fs::metadata(path) {
        Ok(m) => m.is_dir(),
        Err(_e) => {
            let _ = arguments();
            false
        }
    }
}

fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent()?.to_str()
}

/// 0x15020f0, inlined into every function below.
pub fn ensure_dirs(path: &str) -> Result<()> {
    #[cfg(not(feature = "neg_unwrap_or"))]
    let mut parent = parent_dir(path);
    #[cfg(not(feature = "neg_unwrap_or"))]
    let dir: &str = parent.get_or_insert(path);
    #[cfg(feature = "neg_unwrap_or")]
    let parent = parent_dir(path);
    #[cfg(feature = "neg_unwrap_or")]
    let dir = parent.unwrap_or(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

/// 0x15024a0
#[track_caller]
pub fn write_bytes_to_file(bytes: &[u8], path: &str) -> Result<()> {
    let tmp = tmp_path(&format!("fu_write_string_to_file_tmp/{}", crate::word::word()));
    std::fs::write(&tmp, bytes).map_err(|e| anyhow!("write_bytes_to_file {tmp}, {path}: {e}"))?;
    ensure_dirs(path)?;
    mv(&tmp, path)
}

/// 0x15028f0
#[track_caller]
pub fn copy_dir_with_options(src: &str, dst: &str, link: bool) -> Result<()> {
    if !is_dir(src) {
        return Err(crate::err!("copy_dir_with_options {src}"));
    }
    ensure_dirs(dst)?;
    sh!("cp", if link { "-al" } else { "-R" }, src, dst).run()
}

/// 0x1502da0, source of RE-009-node115-checkpoint-publication
#[track_caller]
pub fn mv(src: &str, dst: &str) -> Result<()> {
    if !Path::new(src).exists() {
        return Err(crate::err!("mv {src}"));
    }
    let words = ["mv", src, dst];
    crate::shell::Shell::from_words(&words, Output::Discard)?.run_ref()
}

/// 0x1502f90
pub fn tmp_path(name: &str) -> String {
    let tmp = "tmp";
    let path = format!("{}/{}/{}", STATIC_CONFIG.cham_dir, tmp, name);
    if let Err(_e) = ensure_dirs(&path) {
        let fallback = format!("/tmp/{path}");
        if ensure_dirs(&fallback).is_ok() {
            return fallback;
        }
    }
    path
}

/// 0x1505a50
#[track_caller]
pub fn touch(path: &str) -> Result<()> {
    if is_file(path) {
        return Ok(());
    }
    ensure_dirs(path)?;
    #[cfg(not(feature = "neg_empty_slice"))]
    return write_bytes_to_file(&Vec::new(), path);
    #[cfg(feature = "neg_empty_slice")]
    write_bytes_to_file(&[], path)
}

/// Create a missing directory.
pub fn ensure_dir_exist(dir: &str) -> Result<()> {
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

/// 0x1561530
pub fn remove_dir(dir: &str) -> Result<()> {
    crate::sleep_retry::sleep_retry(|| Ok(std::fs::remove_dir_all(dir)?), "remove_dir", None)
}

fn entries(dir: &str) -> Result<BTreeSet<(String, bool)>> {
    let list = std::fs::read_dir(dir)?;
    Ok(list
        .filter_map(|entry| {
            let _directory = &dir;
            let entry = match entry {
                Ok(entry) => entry,
                Err(_e) => return None,
            };
            let path = entry.path();
            let is_dir = path.is_dir();
            Some((path.to_str()?.to_string(), is_dir))
        })
        .collect())
}

/// 0x1501290
#[track_caller]
pub fn directories(dir: &str) -> Result<BTreeSet<String>> {
    let entries = entries(dir)?;
    Ok(entries.into_iter().filter(|e| e.1).map(|e| e.0).collect())
}

pub fn others(dir: &str) -> Result<BTreeSet<String>> {
    Ok(entries(dir)?.into_iter().filter(|e| !e.1).map(|e| e.0).collect())
}

/// 0x1505de0
#[track_caller]
pub fn copy_file(src: &str, dst: &str) -> Result<()> {
    if !is_file(src) {
        return Err(crate::err!("copy_file: source file {src} doesn't exist"));
    }
    ensure_dirs(dst)?;
    crate::sleep_retry::sleep_retry(
        || Ok(std::fs::copy(src, dst)?),
        "copy_file",
        Some(&[Duration(1.0), Duration(5.0), Duration(30.0)]),
    )?;
    Ok(())
}

/// 0x422f320: JSON, or MessagePack for the extension rmp.
#[track_caller]
pub fn savep<T: serde::Serialize>(value: &T, path: &str) -> Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if Path::new(path).extension().is_some_and(|s| s.eq_ignore_ascii_case(OsStr::new("rmp"))) {
        rmp_serde::to_vec_named(value).map_err(|e| anyhow!("savep {path}: {e}"))?
    } else {
        serde_json::to_vec_pretty(value).map_err(|e| anyhow!("savep {path}: {e}"))?
    };
    ensure_dirs(path)?;
    write_bytes_to_file(&bytes, path)
}







































































/// The call is at base/src/fu.rs:256:23 (0x63fc108).
pub fn create_empty_file(path: &str) {
    if let Err(err) = touch(path) {
        drop(err);
    }
}
