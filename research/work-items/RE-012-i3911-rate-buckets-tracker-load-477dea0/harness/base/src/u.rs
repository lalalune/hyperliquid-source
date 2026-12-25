#![forbid(unsafe_code)]
//! Document reader/writer boundaries for node #115 FileModTimeTracker.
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
    if std::path::Path::new(&path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rmp"))
    {
        let bytes = fs::read(&path).map_err(|err| anyhow!("read: {path}: {err}"))?;
        let value = rmp_from_slice(&bytes).map_err(|err| anyhow!("rmp_from_slice: {path}: {err}"))?;
        Ok(value)
    } else {
        let text = fs::read_to_string(&path).map_err(|err| anyhow!("read_to_string: {path}: {err}"))?;
        let value: T =
            serde_json::from_str(&text).map_err(|err| anyhow!("serde_json::from_str: {path}: {err}"))?;
        Ok(value)
    }
}

fn rmp_from_slice<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, rmp_serde::decode::Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(bytes);
    decoder.set_max_depth(32);
    T::deserialize(&mut decoder)
}

#[inline(never)]
#[track_caller]
pub fn write_to_file<T: Serialize>(value: &T, path: &str) -> anyhow::Result<()> {
    let text = serde_json::to_string(value)?;
    fs::write(path, text)
        .map_err(|err| anyhow!("write: {path}: {err} at {}", std::panic::Location::caller()))
}
