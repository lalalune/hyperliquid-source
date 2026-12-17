//! Generic state writer of the node utility crate.
use anyhow::anyhow;
use serde::Serialize;
use std::path::Path;

/// 0x15020f0 (stand-in body, only the call boundary is compared).
#[inline(never)]
pub fn ensure_parent(path: &str) -> anyhow::Result<()> {
    if let Some(p) = Path::new(path).parent() {
        if !p.as_os_str().is_empty() && !p.exists() {
            std::fs::DirBuilder::new().recursive(true).create(p)?;
        }
    }
    Ok(())
}

/// 0x15024a0 (stand-in body, only the call boundary is compared).
#[track_caller]
#[inline(never)]
pub fn write_bytes(bytes: &[u8], path: &str) -> anyhow::Result<()> {
    std::hint::black_box((bytes, path, std::panic::Location::caller()));
    Ok(())
}

#[track_caller]
#[inline(never)]
pub fn write_value<T: Serialize>(value: &T, path: &str) -> anyhow::Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if Path::new(path).extension().is_some_and(|e| e.eq_ignore_ascii_case("rmp")) {
        rmp_serde::to_vec_named(value).map_err(|e| anyhow!("savep {path}: {e}"))?
    } else {
        serde_json::to_vec_pretty(value).map_err(|e| anyhow!("savep {path}: {e}"))?
    };
    ensure_parent(path)?;
    write_bytes(&bytes, path)
}

/// Another JSON integer user in the unit of the writers. With a second caller the decimal formatter
/// (itoa write, node 0x26d4420) stays a shared function instead of being absorbed by its only caller.
#[inline(never)]
pub fn compact<T: Serialize>(value: &T) -> Option<String> {
    serde_json::to_string(value).ok()
}
