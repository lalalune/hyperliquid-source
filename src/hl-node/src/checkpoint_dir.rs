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

/// Remove a staging directory on any early error before rename completes.
struct StagingCleanup<'a> {
    path: &'a Path,
    armed: bool,
}

impl Drop for StagingCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_staging(self.path);
        }
    }
}

/// Staging is incomplete by definition, so clear whatever sits at its path.
/// A regular file or symlink there is not a directory: `remove_dir_all`
/// fails on it, which would block every later `recover` and `publish`.
fn remove_staging(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Write `files` as the new content of `checkpoint`.
pub(crate) fn publish(checkpoint: &Path, files: &[(&str, &[u8])]) -> io::Result<()> {
    let (parent, name) = parent_of(checkpoint)?;
    fs::create_dir_all(parent)?;
    recover(parent)?;
    let staging = parent.join(format!("{STAGING}{name}"));
    fs::create_dir(&staging)?;
    let mut cleanup = StagingCleanup {
        path: &staging,
        armed: true,
    };
    for (file_name, bytes) in files {
        let mut file = File::create(staging.join(file_name))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    sync_dir(&staging)?;
    let replaced = parent.join(format!("{REPLACED}{name}"));
    match fs::rename(checkpoint, &replaced) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if let Err(error) = fs::rename(&staging, checkpoint) {
        // Keep the previous checkpoint available to this process as well; leave
        // `cleanup.armed = true` so `Drop` still removes `staging` if `recover` fails.
        let _ = recover(parent);
        return Err(error);
    }
    cleanup.armed = false;
    sync_dir(parent)?;
    recover(parent)
}

/// The newest complete checkpoint an interrupted `publish` left under its
/// `.replaced-<height>` name, for readers that must not mutate the directory
/// (`recover` would rename it back). A live directory at the same height is
/// the newer checkpoint, so callers only use this above the live height.
pub(crate) fn interrupted_replacement(parent: &Path) -> Option<(u64, PathBuf)> {
    fs::read_dir(parent)
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let name = entry.file_name();
            let height: u64 = name.to_str()?.strip_prefix(REPLACED)?.parse().ok()?;
            if name.to_str()? != format!("{REPLACED}{height}") {
                return None;
            }
            let path = entry.path();
            (path.join("CHECKPOINT_COMPLETE").is_file()
                && path.join("checkpoint.bin").is_file())
            .then_some((height, path))
        })
        .max_by_key(|(height, _)| *height)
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
            remove_staging(&path)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_staging_write_cleans_up_temp_dir_and_preserves_prior_checkpoint() {
        let dir = std::env::temp_dir().join(format!(
            "hl-cpdir-cleanup-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let parent = dir.join("checkpoint");
        let cp = parent.join("7");

        publish(&cp, &[("checkpoint.bin", b"valid-v1"), ("CHECKPOINT_COMPLETE", b"")]).unwrap();
        assert_eq!(fs::read(cp.join("checkpoint.bin")).unwrap(), b"valid-v1");

        // Inject a write failure mid-staging (nested missing directory fails File::create).
        let err = publish(
            &cp,
            &[
                ("checkpoint.bin", b"partial-v2"),
                ("missing-subdir/fail.bin", b"boom"),
            ],
        );
        assert!(err.is_err());

        // Staging dir MUST have been cleaned up and prior live checkpoint MUST be untouched.
        let entries: Vec<String> = fs::read_dir(&parent)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["7"]);
        assert_eq!(fs::read(cp.join("checkpoint.bin")).unwrap(), b"valid-v1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_restores_replaced_dir_and_drops_orphaned_staging() {
        let dir = std::env::temp_dir().join(format!(
            "hl-cpdir-recover-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let parent = dir.join("checkpoint");
        let staging = parent.join(".staging-9");
        let replaced = parent.join(".replaced-9");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&replaced).unwrap();
        fs::write(staging.join("checkpoint.bin"), b"incomplete").unwrap();
        fs::write(replaced.join("checkpoint.bin"), b"complete-old").unwrap();

        recover(&parent).unwrap();
        assert!(!staging.exists());
        assert!(!replaced.exists());
        assert_eq!(
            fs::read(parent.join("9/checkpoint.bin")).unwrap(),
            b"complete-old"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_clears_a_staging_path_that_is_not_a_directory() {
        let dir = std::env::temp_dir().join(format!(
            "hl-cpdir-staging-file-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let parent = dir.join("checkpoint");
        let cp = parent.join("7");
        publish(&cp, &[("checkpoint.bin", b"valid-v1"), ("CHECKPOINT_COMPLETE", b"")]).unwrap();

        // A regular file at the staging path is not a directory, so
        // remove_dir_all would fail and block recovery and publishing.
        fs::write(parent.join(".staging-7"), b"not a directory").unwrap();
        recover(&parent).unwrap();
        assert!(!parent.join(".staging-7").exists());
        assert_eq!(fs::read(cp.join("checkpoint.bin")).unwrap(), b"valid-v1");

        publish(&cp, &[("checkpoint.bin", b"valid-v2"), ("CHECKPOINT_COMPLETE", b"")]).unwrap();
        assert_eq!(fs::read(cp.join("checkpoint.bin")).unwrap(), b"valid-v2");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_replacement_finds_newest_complete_replaced_dir() {
        let dir = std::env::temp_dir().join(format!(
            "hl-cpdir-interrupted-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        for (name, complete) in [(".replaced-2", true), (".replaced-5", true), (".replaced-9", false)] {
            let cp = dir.join(name);
            fs::create_dir_all(&cp).unwrap();
            fs::write(cp.join("checkpoint.bin"), b"payload").unwrap();
            if complete {
                fs::write(cp.join("CHECKPOINT_COMPLETE"), b"").unwrap();
            }
        }
        let (height, path) = interrupted_replacement(&dir).unwrap();
        assert_eq!(height, 5);
        assert_eq!(path, dir.join(".replaced-5"));
        let _ = fs::remove_dir_all(&dir);
    }
}
