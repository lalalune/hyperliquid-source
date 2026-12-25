//! File helpers: path tests, the typed document reader and the typed document writer.
use crate::build_mode::arguments;
use crate::static_config::STATIC_CONFIG;
use anyhow::{anyhow, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::path::Path;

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

pub fn expand_tilde(path: &str) -> String {
    path.strip_prefix("~/")
        .map_or_else(|| path.to_string(), |rest| format!("{}/{}", STATIC_CONFIG.home_dir, rest))
}

fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent()?.to_str()
}

pub fn ensure_dirs(path: &str) -> Result<()> {
    let mut parent = parent_dir(path);
    let dir: &str = parent.get_or_insert(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

pub fn tmp_path(name: &str) -> String {
    let tmp = "tmp";
    let path = format!("{}/{}/{}", STATIC_CONFIG.tmp_dir, tmp, name);
    if let Err(_e) = ensure_dirs(&path) {
        let fallback = format!("/tmp/{path}");
        if ensure_dirs(&fallback).is_ok() {
            return fallback;
        }
    }
    path
}

/// Stand-in for the publication step 0x15024a0: only its call boundary matters.
#[inline(never)]
#[track_caller]
pub fn write_bytes(bytes: &[u8], path: &str) -> Result<()> {
    let at = std::panic::Location::caller();
    std::fs::write(path, bytes).map_err(|e| anyhow!("{at}: {e}"))
}

fn is_rmp(path: &str) -> bool {
    Path::new(path).extension().is_some_and(|e| e.eq_ignore_ascii_case("rmp"))
}

fn rmp<T: DeserializeOwned>(data: &[u8]) -> std::result::Result<T, rmp_serde::decode::Error> {
    let mut de = rmp_serde::Deserializer::from_read_ref(data);
    de.set_max_depth(32);
    T::deserialize(&mut de)
}

#[track_caller]
pub fn read_typed<T: DeserializeOwned>(path: &str) -> Result<T> {
    let path = expand_tilde(path);
    if !is_file(&path) {
        return Err(crate::err!("missing file: {path}"));
    }
    if is_rmp(&path) {
        let data = std::fs::read(&path).map_err(|e| anyhow!("read: {path}: {e}"))?;
        Ok(rmp(&data).map_err(|e| anyhow!("rmp_from_slice: {path}: {e}"))?)
    } else {
        let data = std::fs::read_to_string(&path).map_err(|e| anyhow!("read_to_string: {path}: {e}"))?;
        Ok(serde_json::from_str(&data).map_err(|e| anyhow!("serde_json::from_str: {path}: {e}"))?)
    }
}

/// None when the file does not exist.
#[track_caller]
pub fn read_optional<T: DeserializeOwned>(path: &str) -> Result<Option<T>> {
    Ok(if is_file(path) { Some(read_typed(path)?) } else { None })
}

/// The default value when the file cannot be read.
#[inline(never)]
#[track_caller]
pub fn read_or_default<T: DeserializeOwned + Default>(path: &str) -> T {
    read_typed(path).unwrap_or_default()
}

#[track_caller]
pub fn write_typed<T: Serialize>(value: &T, path: &str) -> Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if is_rmp(path) {
        rmp_serde::to_vec_named(value).map_err(|e| anyhow!("savep {path}: {e}"))?
    } else {
        serde_json::to_vec_pretty(value).map_err(|e| anyhow!("savep {path}: {e}"))?
    };
    ensure_dirs(path)?;
    write_bytes(&bytes, path)
}

/// Create an empty file unless it exists.
#[track_caller]
pub fn touch(path: &str) -> Result<()> {
    if is_file(path) {
        return Ok(());
    }
    ensure_dirs(path)?;
    write_bytes(&Vec::new(), path)
}
