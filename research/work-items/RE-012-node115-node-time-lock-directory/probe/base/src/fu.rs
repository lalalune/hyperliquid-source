use crate::{command::command, filler, Error};
use std::{fs, path::Path};

/// Stand-in for 0x1500a60, which also forces the command line static on an error.
pub fn is_dir(path: &str) -> bool {
    if !Path::new(path).exists() {
        return false;
    }
    match fs::metadata(path) {
        Ok(metadata) => metadata.is_dir(),
        Err(_err) => {
            command();
            false
        }
    }
}

/// Inlined into its caller.
pub fn ensure_dirs(path: &str) -> Result<(), Error> {
    if is_dir(path) {
        return Ok(());
    }
    fs::create_dir_all(path).map_err(|err| anyhow::anyhow!("ensure_dirs {path}: {err}"))
}

filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
