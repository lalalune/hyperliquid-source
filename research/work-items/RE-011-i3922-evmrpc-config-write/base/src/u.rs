//! Document reader, node115-base u.rs.
use crate::boundary::{expand, is_file};
use anyhow::anyhow;
use node115_base::limited_display::LimitedDisplay;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs;

#[inline(never)]
#[track_caller]
pub fn read_from_file<T: DeserializeOwned>(path: &str) -> anyhow::Result<T> {
    let path = expand(path);
    if !is_file(&path) {
        let message = format!("{}", LimitedDisplay(format_args!("missing file: {path}")));
        return Err(anyhow::Error::msg(message));
    }
    if std::path::Path::new(&path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("rmp")) {
        let bytes = fs::read(&path).map_err(|err| anyhow!("read: {path}: {err}"))?;
        let value = rmp_from_slice(&bytes).map_err(|err| anyhow!("rmp_from_slice: {path}: {err}"))?;
        Ok(value)
    } else {
        let text = fs::read_to_string(&path).map_err(|err| anyhow!("read_to_string: {path}: {err}"))?;
        let value: T = serde_json::from_str(&text).map_err(|err| anyhow!("serde_json::from_str: {path}: {err}"))?;
        Ok(value)
    }
}


fn rmp_from_slice<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, rmp_serde::decode::Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(bytes);
    decoder.set_max_depth(32);
    T::deserialize(&mut decoder)
}

/// Other users of OsStr::eq_ignore_ascii_case, so that it stays out of line (node 0x159fca0) as in the node.
pub mod ext_a {
    #[inline(never)]
    pub fn is(path: &str) -> bool {
        std::path::Path::new(path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    }
}

pub mod ext_b {
    #[inline(never)]
    pub fn is(path: &str) -> bool {
        std::path::Path::new(path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("lz4"))
    }
}

/// Writer model of node115-base u.rs write_to_file (node 0x1740650 for EvmRpcConfig): "/dev/null" is skipped,
/// a ".rmp" path is written with rmp_serde::to_vec_named, any other path as pretty JSON, then the parent directory is
/// prepared (0x15020f0) and the bytes are written (0x15024a0, which takes the caller Location).
#[inline(never)]
#[track_caller]
pub fn write_to_file<T: Serialize + ?Sized>(value: &T, path: &str) -> anyhow::Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if std::path::Path::new(path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("rmp")) {
        rmp_serde::to_vec_named(value).map_err(|err| anyhow!("rmp_serde::to_vec_named: {path}: {err}"))?
    } else {
        serde_json::to_vec_pretty(value).map_err(|err| anyhow!("serde_json::to_vec_pretty: {path}: {err}"))?
    };
    crate::boundary::create_parent_dir(path)?;
    crate::boundary::write_bytes(&bytes, path)
}
