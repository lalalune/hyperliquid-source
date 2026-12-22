//! Publish a local checkpoint directory so that a kill between any two
//! filesystem steps leaves a complete checkpoint or the one before it.
//!
//! Node #115 publishes single files the same way: write a temporary name, then
//! move it over the target (`0x15024a0`, `RE-009-atomic-write-115`). Discovery
//! skips names that are not decimal heights, so these two stay invisible.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const STAGING: &str = ".staging-";
const REPLACED: &str = ".replaced-";

fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn parent_of(checkpoint: &Path) -> io::Result<(&Path, &str)> {
    match (checkpoint.parent(), checkpoint.file_name().and_then(|name| name.to_str())) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "checkpoint path has no height")),
    }
}

/// Write `files` as the new content of `checkpoint`.
pub(crate) fn publish(checkpoint: &Path, files: &[(&str, &[u8])]) -> io::Result<()> {
    let (parent, name) = parent_of(checkpoint)?;
    fs::create_dir_all(parent)?;
    recover(parent)?;
    let staging = parent.join(format!("{STAGING}{name}"));
    fs::create_dir(&staging)?;
    let write_result: io::Result<()> = (|| {
        for (file_name, bytes) in files {
            let mut file = File::create(staging.join(file_name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        sync_dir(&staging)
    })();
    if let Err(error) = write_result {
        // Free staging bytes immediately on ENOSPC/EFBIG so a full disk is not clogged.
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    let replaced = parent.join(format!("{REPLACED}{name}"));
    match fs::rename(checkpoint, &replaced) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if let Err(error) = fs::rename(&staging, checkpoint) {
        // Keep the previous checkpoint available to this process as well.
        let _ = recover(parent);
        return Err(error);
    }
    sync_dir(parent)?;
    recover(parent)
}

/// Finish or undo whatever an interrupted `publish` left in `parent`.
pub(crate) fn recover(parent: &Path) -> io::Result<()> {
    let names: Vec<PathBuf> = fs::read_dir(parent)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<_>>()?;
    let mut changed = false;
    for path in names {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.starts_with(STAGING) {
            fs::remove_dir_all(&path)?;
            changed = true;
        } else if let Some(height) = name.strip_prefix(REPLACED) {
            let live = parent.join(height);
            if live.exists() {
                keep_other_files(&path, &live)?;
                fs::remove_dir_all(&path)?;
            } else {
                fs::rename(&path, &live)?;
            }
            changed = true;
        }
    }
    if changed { sync_dir(parent) } else { Ok(()) }
}

/// Shard snapshots and their markers share the height directory.
fn keep_other_files(from: &Path, to: &Path) -> io::Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if !target.exists() {
            fs::rename(entry.path(), target)?;
        }
    }
    sync_dir(to)
}
