//! File utilities.
use std::path::Path;

#[inline(never)]
fn is_dir(candidate: &str) -> bool {
    if !Path::new(candidate).exists() {
        return false;
    }
    match std::fs::metadata(candidate) {
        Ok(info) => info.is_dir(),
        Err(_error) => {
            let _ = crate::arguments::cached_arguments();
            false
        }
    }
}

fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent().and_then(Path::to_str)
}

#[inline(never)]
pub fn ensure_dirs(path: &str) -> anyhow::Result<()> {
    let parent = parent_dir(path);
    let dir = parent.unwrap_or(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}
