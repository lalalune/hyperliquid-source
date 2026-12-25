use global_constants::STATIC_CONFIG;
use std::path::Path;

#[inline(never)]
pub fn is_dir(candidate: &str) -> bool {
    if !Path::new(candidate).exists() {
        return false;
    }
    match std::fs::metadata(candidate) {
        Ok(info) => info.is_dir(),
        Err(_error) => {
            let _ = node115_base::build_mode::cached_arguments();
            false
        }
    }
}

fn parent_dir(path: &str) -> Option<&str> {
    Path::new(path).parent()?.to_str()
}

// The record_writer version forces an out-of-line call. In this caller #115
// inlines both checks, while also retaining a separate body at 0x15020f0.
pub fn ensure_dirs(path: &str) -> anyhow::Result<()> {
    let parent = parent_dir(path);
    let dir = parent.unwrap_or(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|err| anyhow::anyhow!("ensure_dirs {dir}: {err}"))?;
    }
    Ok(())
}

pub fn tmp_path(name: &str) -> String {
    node115_base::fu::tmp_path(name, || &STATIC_CONFIG.cham_dir, ensure_dirs)
}
