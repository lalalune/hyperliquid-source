use anyhow::anyhow;
use serde::Serialize;
use std::path::Path;

#[inline(never)]
pub fn ensure_parent(path: &str) -> anyhow::Result<()> {
    if let Some(p) = Path::new(path).parent() {
        if !p.as_os_str().is_empty() && !p.exists() {
            std::fs::DirBuilder::new().recursive(true).create(p)?;
        }
    }
    Ok(())
}

#[track_caller]
#[inline(never)]
pub fn write_bytes(bytes: &[u8], path: &str) -> anyhow::Result<()> {
    std::hint::black_box((bytes, path, std::panic::Location::caller()));
    Ok(())
}

#[track_caller]
pub fn write_value<T: Serialize>(value: &T, path: &str) -> anyhow::Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("rmp"))
    {
        rmp_serde::to_vec_named(value).map_err(|e| anyhow!("savep {path}: {e}"))?
    } else {
        serde_json::to_vec_pretty(value).map_err(|e| anyhow!("savep {path}: {e}"))?
    };
    ensure_parent(path)?;
    write_bytes(&bytes, path)
}

#[derive(Serialize)]
#[serde(transparent)]
pub struct Duration(pub f64);
#[derive(Serialize)]
#[serde(transparent)]
pub struct Wei(pub u64);

use std::num::NonZeroU64;
#[derive(Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
#[derive(Serialize)]
pub struct BucketLimits {
    pub n: usize,
    pub m: NonZeroU64,
}
#[derive(Serialize)]
pub struct BucketCounter {
    pub n: u64,
    pub t: Time,
}
