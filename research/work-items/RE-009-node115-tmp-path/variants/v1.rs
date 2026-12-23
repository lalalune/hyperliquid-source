fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent()?.to_str()
}

pub fn ensure_dirs(path: &str) -> Result<()> {
    let dir = match parent_dir(path) {
        Some(dir) => dir,
        None => path,
    };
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

