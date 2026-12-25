// The shared fallback also occurs in the retrying file copy at 0x1505de0.
fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent()?.to_str()
}

pub fn ensure_dirs(path: &str) -> Result<()> {
    let mut parent = parent_dir(path);
    let selected = *parent.get_or_insert(path);
    let dir = selected;
    if !is_dir(dir) {
        std::fs::create_dir_all(&dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}
