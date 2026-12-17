//! Generic document reader of the node utility crate.
use anyhow::anyhow;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::fmt::{self, Display, Formatter};
use std::fs;
use std::path::Path;

/// 0x1500c10 (stand-in body, only the call boundary is compared).
#[inline(never)]
pub fn expand(path: &str) -> String {
    std::hint::black_box(path).to_owned()
}

/// 0x1500d20 (stand-in body, only the call boundary is compared).
#[inline(never)]
pub fn is_file(path: &str) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file())
}

pub struct LimitedDisplay<T>(pub T);

impl<T: Display> Display for LimitedDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let text = self.0.to_string();
        f.write_str(&text[..text.len().min(10_000)])
    }
}

fn rmp_from_slice<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, rmp_serde::decode::Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(bytes);
    decoder.set_max_depth(32);
    T::deserialize(&mut decoder)
}

pub fn is_rmp(path: &str) -> bool {
    Path::new(path).extension().is_some_and(|e| e.eq_ignore_ascii_case("rmp"))
}

#[track_caller]
#[inline(never)]
pub fn read_from_file<T: DeserializeOwned>(path: &str) -> anyhow::Result<T> {
    let path = expand(path);
    if !is_file(&path) {
        let message = format!("{}", LimitedDisplay(format_args!("missing file: {path}")));
        return Err(anyhow::Error::msg(message));
    }
    if is_rmp(&path) {
        let bytes = fs::read(&path).map_err(|err| anyhow!("read: {path}: {err}"))?;
        let value = rmp_from_slice(&bytes).map_err(|err| anyhow!("rmp_from_slice: {path}: {err}"))?;
        Ok(value)
    } else {
        let text = fs::read_to_string(&path).map_err(|err| anyhow!("read_to_string: {path}: {err}"))?;
        let value: T = serde_json::from_str(&text).map_err(|err| anyhow!("serde_json::from_str: {path}: {err}"))?;
        Ok(value)
    }
}
