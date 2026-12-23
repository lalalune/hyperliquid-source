use crate::build_mode::arguments;
use crate::sh;
use crate::static_config::STATIC_CONFIG;
use anyhow::{Result, anyhow};
use std::collections::BTreeSet;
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

pub fn file_n_lines(path: &str) -> Result<u64> {
    if path.ends_with(".lz4") {
        let _ = arguments();
    }
    let n = sh!("wc", "-l", path)
        .output()?
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("file_n_lines empty wc output {path}"))?
        .parse()?;
    Ok(n)
}

fn try_find(dir: &str) -> Result<BTreeSet<String>> {
    if !is_dir(dir) {
        return Ok(BTreeSet::new());
    }
    let files = sh!("find", dir).output()?.split('\n').map(|l| l.to_string()).collect();
    Ok(files)
}

pub fn find(dir: &str) -> BTreeSet<String> {
    try_find(dir).unwrap_or_default()
}

pub fn read_file_to_string(path: &str) -> Result<String> {
    let s = std::fs::read_to_string(path).map_err(|e| anyhow!("read_file_to_string {path}: {e}"))?;
    Ok(s.trim().to_string())
}

pub fn read_file_to_bytes(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| anyhow!("read_file_to_bytes {path}: {e}"))
}

pub fn file_len(path: &str) -> u64 {
    std::fs::metadata(path).unwrap().len()
}

pub fn remove_file_if_exists(path: &str) -> Result<bool> {
    let exists = is_file(path);
    if exists {
        if let Err(e) = std::fs::remove_file(path) {
            let _ = arguments();
            if is_file(path) {
                return Err(crate::err!("remove_file_if_exists {path}: {e}"));
            }
        }
    }
    Ok(exists)
}

fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent()?.to_str()
}

pub fn ensure_dirs(path: &str) -> Result<()> {
    let parent = parent_dir(path);
    let dir = parent.unwrap_or(path);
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

fn is_rmp(path: &str) -> bool {
    Path::new(path).extension().is_some_and(|e| e.eq_ignore_ascii_case("rmp"))
}

fn rmp<T: serde::de::DeserializeOwned>(data: &[u8]) -> std::result::Result<T, rmp_serde::decode::Error> {
    let mut de = rmp_serde::Deserializer::from_read_ref(data);
    de.set_max_depth(32);
    T::deserialize(&mut de)
}

pub fn read_typed<T: serde::de::DeserializeOwned>(path: &str) -> Result<T> {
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
