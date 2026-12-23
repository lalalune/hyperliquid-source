fn parent_dir(path: &str) -> Option<&str> {
    match Path::new(path).parent() {
        Some(p) => p.to_str(),
        None => None,
    }
}

pub fn ensure_dirs(path: &str) -> Result<()> {
    let parent = parent_dir(path);
    let dir = parent.unwrap_or(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

pub fn tmp_path(name: &str) -> String {
    let tmp = "tmp";
    let path = format!("{}/{}/{}", STATIC_CONFIG.tmp_dir, tmp, name);
    if let Err(_e) = ensure_dirs(&path) {
        let fallback = format!("/tmp/{path}");
        if ensure_dirs(&fallback).is_ok() {
            return fallback;
        }
    }
    path
}

