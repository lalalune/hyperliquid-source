//! Stand-ins for four helpers that node #115 calls through relocated slots.
//! Only their signatures matter here. Their bodies are not reconstructions.
use std::path::Path;

/// Slot 0x64e0978.
#[inline(never)]
pub fn unique_name() -> String {
    format!("{}-{:?}", std::process::id(), std::time::Instant::now())
}

/// Slot 0x64e09f0.
#[inline(never)]
pub fn temporary_path(relative: &str) -> String {
    format!("{}/{relative}", std::env::temp_dir().display())
}

/// Slot 0x64e0028.
#[inline(never)]
pub fn create_parent(path: &str) -> anyhow::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Slot 0x64e0a00. The target passes a caller `Location` as the fifth word.
#[inline(never)]
#[track_caller]
pub fn rename(from: &str, to: &str) -> anyhow::Result<()> {
    let caller = std::panic::Location::caller();
    std::fs::rename(from, to).map_err(|error| anyhow::anyhow!("{caller}: {from} -> {to}: {error}"))
}
