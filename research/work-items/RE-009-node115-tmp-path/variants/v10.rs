fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent()?.to_str()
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
    match ensure_dirs(&path) {
        Ok(()) => path,
        Err(_e) => {
            let fallback = format!("/tmp/{path}");
            match ensure_dirs(&fallback) {
                Ok(()) => fallback,
                Err(_) => path,
            }
        }
    }
}

