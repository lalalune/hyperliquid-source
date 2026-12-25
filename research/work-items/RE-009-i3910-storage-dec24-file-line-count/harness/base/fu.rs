use crate::build_mode::arguments;
use crate::sh;
use crate::shell::Output;
use crate::static_config::STATIC_CONFIG;
use anyhow::{anyhow, Result};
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

fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent()?.to_str()
}

/// 0x15020f0, inlined into every function below.
pub fn ensure_dirs(path: &str) -> Result<()> {
    #[cfg(not(neg_unwrap_or))]
    let mut parent = parent_dir(path);
    #[cfg(not(neg_unwrap_or))]
    let dir: &str = parent.get_or_insert(path);
    #[cfg(neg_unwrap_or)]
    let parent = parent_dir(path);
    #[cfg(neg_unwrap_or)]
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
pub fn copy_dir_with_options(src: &str, dst: &str, link: bool) -> Result<()> {
    if !is_dir(src) {
        return Err(crate::err!("copy_dir_with_options {src}"));
    }
    ensure_dirs(dst)?;
    sh!("cp", if link { "-al" } else { "-R" }, src, dst).run()
}

/// Stand-in for 0x1502da0; close in shape but not equal.
#[track_caller]
pub fn mv(src: &str, dst: &str) -> Result<()> {
    if !Path::new(src).exists() {
        return Err(crate::err!("mv {src}"));
    }
    let mut s = sh!("mv", src, dst);
    s.output = Output::Discard;
    s.run()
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
    #[cfg(not(neg_empty_slice))]
    return write_bytes_to_file(&Vec::new(), path);
    #[cfg(neg_empty_slice)]
    write_bytes_to_file(&[], path)
}

/// 0x1500e50
pub fn file_n_lines(path: &str) -> Result<u64> {
    if path.ends_with(".lz4") {
        let _ = arguments();
    }
    #[cfg(not(any(neg_cold_message, neg_split, neg_return)))]
    {
        Ok(sh!("wc", "-l", path)
            .output()?
            .split_whitespace()
            .next()
            .ok_or_else(|| crate::shell::message(format_args!("file_n_lines empty wc output {path}")))?
            .parse()?)
    }
    #[cfg(neg_cold_message)]
    {
        Ok(sh!("wc", "-l", path)
            .output()?
            .split_whitespace()
            .next()
            .ok_or_else(|| anyhow!("file_n_lines empty wc output {path}"))?
            .parse()?)
    }
    #[cfg(neg_return)]
    return Ok(sh!("wc", "-l", path)
            .output()?
            .split_whitespace()
            .next()
            .ok_or_else(|| crate::shell::message(format_args!("file_n_lines empty wc output {path}")))?
            .parse()?);
    #[cfg(neg_split)]
    {
        let output = sh!("wc", "-l", path).output()?;
        let first = output.split_whitespace().next();
        Ok(first.ok_or_else(|| crate::shell::message(format_args!("file_n_lines empty wc output {path}")))?.parse()?)
    }
}
