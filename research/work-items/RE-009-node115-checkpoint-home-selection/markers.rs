#![forbid(unsafe_code)]

use std::fmt;
use std::sync::LazyLock;

#[path = "../../../src/node115-db/src/owned_db_home/build_mode.rs"]
mod build_mode;

static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));

pub struct Home(pub String);

impl fmt::Display for Home {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let args = format_args!("{}", &self.0);
        f.write_fmt(args)
    }
}

#[inline(never)]
pub fn checkpoint_dir(home: &Home) -> String {
    format!("{home}/checkpoint")
}

// Project just the outer directory and the names admitted for a subsequent scan.
pub fn directories(home: &Home) -> anyhow::Result<Vec<std::path::PathBuf>> {
    let outer = checkpoint_dir(home);
    if !is_dir(&outer) {
        anyhow::bail!("checkpoint outer dir does not exist {outer}");
    }
    let listing = std::fs::read_dir(outer)?;
    Ok(listing
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| p.is_dir())
        .collect())
}

// Prepare the synthetic per-height checkpoint directory before marker creation.
pub fn prepare(home: &Home, height: u64) -> anyhow::Result<String> {
    let outer = checkpoint_dir(home);
    let dir = format!("{outer}/{height}");
    predicates::ensure_dirs(&format!("{dir}/CHECKPOINT_COMPLETE"))?;
    Ok(dir)
}

mod predicates {
    use super::BUILD_MODE;
    use std::path::Path;
    #[inline(never)]
    pub fn ensure_dirs(path: &str) -> anyhow::Result<()> {
        let dir = Path::new(path)
            .parent()
            .and_then(Path::to_str)
            .unwrap_or(path);
        if !is_dir(dir) {
            std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("ensure_dirs {dir}: {e}"))?;
        }
        Ok(())
    }

    #[inline(never)]
    pub fn is_file(path: &str) -> bool {
        if !Path::new(path).exists() {
            return false;
        }
        match std::fs::metadata(path) {
            Ok(metadata) => metadata.is_file(),
            Err(_error) => {
                let _ = &*BUILD_MODE;
                false
            }
        }
    }
    #[inline(never)]
    pub fn is_dir(path: &str) -> bool {
        if !Path::new(path).exists() {
            return false;
        }
        match std::fs::metadata(path) {
            Ok(metadata) => metadata.is_dir(),
            Err(_error) => {
                let _ = &*BUILD_MODE;
                false
            }
        }
    }
}
pub use predicates::{is_dir, is_file};
