//! Read-only file-or-directory modification age (Linux x86-64 node #115).
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, SystemTimeError};

/// Select the native direct-age or recursive-age path.
#[derive(Clone, Copy, Debug)]
pub enum FileOrTree<'a> {
    Path(&'a Path),
    Tree(&'a Path),
}

/// Native age failures distinguish a metadata error from a future timestamp.
#[derive(Debug)]
pub enum AgeError {
    Metadata(io::Error),
    Future(SystemTimeError),
}

/// Calculate age with a fresh wall-clock sample for each successful metadata read.
pub fn age(target: FileOrTree<'_>) -> Result<f64, AgeError> {
    age_with_clock(target, SystemTime::now)
}

/// Calculate age at a caller-supplied wall-clock instant.
pub fn age_at(target: FileOrTree<'_>, now: SystemTime) -> Result<f64, AgeError> {
    age_with_clock(target, || now)
}

fn own_age(path: &Path, clock: &mut impl FnMut() -> SystemTime) -> Result<f64, AgeError> {
    let modified = fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .map_err(AgeError::Metadata)?;
    let elapsed = clock().duration_since(modified).map_err(AgeError::Future)?;
    Ok(elapsed.as_secs() as f64 + f64::from(elapsed.subsec_micros()) / 1_000_000.0)
}

fn age_with_clock(
    target: FileOrTree<'_>,
    mut clock: impl FnMut() -> SystemTime,
) -> Result<f64, AgeError> {
    let root = match target {
        FileOrTree::Path(path) => return own_age(path, &mut clock),
        FileOrTree::Tree(root) => root,
    };
    if let Ok(paths) = list_tree(root) {
        let mut youngest = None;
        for path in paths {
            if let Ok(candidate) = own_age(&path, &mut clock)
                && youngest.is_none_or(|current| candidate < current)
            {
                youngest = Some(candidate);
            }
        }
        if let Some(youngest) = youngest {
            return Ok(youngest);
        }
    }
    own_age(root, &mut clock)
}

/// Ordinary stable Unix paths: include the root and descend real directories,
/// not symbolic links. This does not invoke the native shell-based listing.
fn list_tree(root: &Path) -> io::Result<Vec<PathBuf>> {
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut pending = vec![root.to_path_buf()];
    let mut paths = Vec::new();
    while let Some(path) = pending.pop() {
        if fs::symlink_metadata(&path)?.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        }
        paths.push(path);
    }
    paths.sort_unstable_by(|a, b| {
        a.as_os_str()
            .as_encoded_bytes()
            .cmp(b.as_os_str().as_encoded_bytes())
    });
    Ok(paths)
}
