//! The JSON branch of the file writer 0x4773b90, for its error message. The reader of the same configuration is in the
//! unit because the two share the drops of the io and serde_json errors.
#[path = "../../../../RE-012-node115-ip-config-reader/model/src/lib.rs"]
pub mod reader;

use anyhow::anyhow;

/// Serialize the configuration for a file; an error names the path, which is a `&str` here.
#[inline(never)]
pub fn savep(value: &reader::AlertConfig, path: &str) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|err| anyhow!("savep {path}: {err}"))?;
    store(path, &bytes)
}

#[inline(never)]
fn store(path: &str, bytes: &[u8]) -> anyhow::Result<()> {
    Ok(std::fs::write(path, bytes)?)
}
