use std::{ffi::OsStr, path::Path};

/// Stand-in for the storage parent preparation (0x15020f0 in node 115).
#[inline(never)]
pub fn ensure_dirs(path: &str) -> anyhow::Result<()> {
    std::hint::black_box(path);
    Ok(())
}

/// Stand-in for the storage file writer (0x15024a0 in node 115).
#[inline(never)]
#[track_caller]
pub fn write_file(bytes: &[u8], path: &str) -> anyhow::Result<()> {
    std::hint::black_box((bytes, path));
    Ok(())
}

/// Storage savep: /dev/null sentinel, MessagePack for a .rmp extension, pretty JSON otherwise.
#[track_caller]
pub fn savep<T: serde::Serialize>(value: &T, path: &str) -> anyhow::Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if Path::new(path)
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case(OsStr::new("rmp")))
    {
        rmp_serde::to_vec_named(value).map_err(|e| anyhow::anyhow!("savep {path}: {e}"))?
    } else {
        serde_json::to_vec_pretty(value).map_err(|e| anyhow::anyhow!("savep {path}: {e}"))?
    };
    ensure_dirs(path)?;
    write_file(&bytes, path)
}
