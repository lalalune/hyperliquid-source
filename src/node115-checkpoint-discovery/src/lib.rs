//! Read-only projection of the local node 115 checkpoint discovery path.
use node115_startup_admission::{Entry, Metadata, View, admit_listing};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Path, PathBuf};

// The three scan diagnostics all select 0x41ca900. Its writer shares
// 0x14cd3b0 with the base timestamp diagnostic.
#[path = "../../node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;

mod predicate;
use predicate::matches_kind;

#[allow(dead_code)]
#[path = "../../node115-base/src/build_mode.rs"]
mod build_mode;

fn initialize_arguments() {
    let _ = build_mode::cached_arguments();
}

#[derive(Debug, PartialEq, Eq)]
pub struct Candidate {
    pub height: u64,
    pub path: PathBuf,
}

/// Distinct outcomes of the #115 directory scan at 0x4468e30.
/// Paths in diagnostics are full names, including the checkpoint directory.
#[derive(Debug)]
pub enum ScanError {
    Missing(PathBuf),
    Listing(io::Error),
    NoHeights(BTreeSet<String>),
    NoComplete(Vec<String>),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(dir) => LimitedDisplay(format_args!(
                "checkpoint outer dir does not exist {}",
                dir.display()
            ))
            .fmt(f),
            Self::Listing(error) => error.fmt(f),
            Self::NoHeights(names) => {
                LimitedDisplay(format_args!("no checkpoints to load: {names:?}")).fmt(f)
            }
            // At 0x44694b0 the first argument is the canonical Vec<String>
            // and the second is a Vec<&String> of its rejected entries. When
            // no canonical height passed, every path appears in both lists.
            Self::NoComplete(paths) => LimitedDisplay(format_args!(
                "unable to load any current checkpoint from {paths:?} {paths:?}"
            ))
            .fmt(f),
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Listing(error) => Some(error),
            _ => None,
        }
    }
}

fn canonical_paths(directory: &Path, initialize: &impl Fn()) -> Result<Vec<String>, ScanError> {
    if !matches_kind::<true>(directory, initialize) {
        return Err(ScanError::Missing(directory.to_owned()));
    }
    let rows: Vec<_> = fs::read_dir(directory)
        .map_err(ScanError::Listing)?
        .filter_map(Result::ok)
        .map(|entry| {
            let path = entry.path();
            let metadata = fs::metadata(&path)
                .map(|m| Metadata::Mode(m.mode()))
                .unwrap_or(Metadata::Failed);
            (path, metadata)
        })
        .collect();
    let entries: Vec<_> = rows
        .iter()
        .map(|(path, metadata)| Entry::Path {
            joined_path_bytes: path.as_os_str().as_bytes(),
            metadata: *metadata,
        })
        .collect();
    let paths: BTreeSet<_> = admit_listing(View::Directories, Ok::<_, ScanError>(&entries))?
        .into_iter()
        .collect();
    let mut heights: Vec<u64> = paths
        .iter()
        .filter_map(|name| Path::new(name).file_name()?.to_str()?.parse().ok())
        .collect();
    if heights.is_empty() {
        return Err(ScanError::NoHeights(paths));
    }
    heights.sort_unstable_by(|a, b| b.cmp(a));
    // Entry admission already requires UTF-8 for the full joined name.
    Ok(heights
        .into_iter()
        .map(|height| {
            directory
                .join(height.to_string())
                .into_os_string()
                .into_string()
                .expect("admitted checkpoint directory is UTF-8")
        })
        .collect())
}

// 0x446916b parses the last component again. The rejected vector borrows
// whole String records, including distinct rows with equal canonical names.
fn scan_markers(
    paths: &[String],
    initialize: impl Fn(),
) -> (Vec<Candidate>, Vec<&String>) {
    let mut completed = Vec::new();
    let mut rejected = Vec::new();
    for name in paths {
        let Some(height) = name.rsplit('/').next().and_then(|s| s.parse().ok()) else {
            continue;
        };
        let path = Path::new(name);
        if matches_kind::<false>(&path.join("CHECKPOINT_COMPLETE"), &initialize)
            || matches_kind::<false>(&path.join("CHECKPOINT_COMPLETE_EVMSTATE"), &initialize)
        {
            completed.push(Candidate {
                height,
                path: path.to_owned(),
            });
        } else {
            // Both Once reads precede even the capacity check for this borrow.
            // 0x4469394 and 0x446939e each have a separate slow path.
            initialize();
            initialize();
            rejected.push(name);
        }
    }
    if !completed.is_empty() {
        // 0x4469471 skips this check for the two-vector diagnostic.
        initialize();
    }
    (completed, rejected)
}

/// Typed view retaining the canonical paths for callers inspecting failures.
pub fn scan(directory: &Path) -> Result<Vec<Candidate>, ScanError> {
    scan_with_mode(directory, initialize_arguments)
}

/// Use the database owner's argument cache for the marker loop and success path.
pub fn scan_with_mode(
    directory: &Path,
    initialize: impl Fn(),
) -> Result<Vec<Candidate>, ScanError> {
    let paths = canonical_paths(directory, &initialize)?;
    let (completed, _) = scan_markers(&paths, initialize);
    if completed.is_empty() {
        return Err(ScanError::NoComplete(paths));
    }
    Ok(completed)
}

/// Render the scan failure before releasing the borrowed list and its owners.
/// This projects the message only, without the native error object or backtrace.
pub fn scan_message(directory: &Path) -> Result<Vec<Candidate>, String> {
    scan_message_with_mode(directory, initialize_arguments)
}

/// Use the database owner's argument cache for the marker loop and success path.
pub fn scan_message_with_mode(
    directory: &Path,
    initialize: impl Fn(),
) -> Result<Vec<Candidate>, String> {
    let paths = canonical_paths(directory, &initialize).map_err(|error| error.to_string())?;
    let (completed, rejected) = scan_markers(&paths, initialize);
    if completed.is_empty() {
        return Err(LimitedDisplay(format_args!(
            "unable to load any current checkpoint from {paths:?} {rejected:?}"
        ))
        .to_string());
    }
    Ok(completed)
}

/// Listing convenience API. Only an error opening the directory propagates.
pub fn candidates(directory: &Path) -> io::Result<Vec<Candidate>> {
    match scan(directory) {
        Ok(rows) => Ok(rows),
        Err(ScanError::Listing(error)) => Err(error),
        Err(_) => Ok(Vec::new()),
    }
}

/// Select the first admitted row matching this height. The native caller
/// also gets the no-candidate sentinel on the ordinary listing-failure path.
pub fn find_checkpoint(directory: &Path, requested: u64) -> Option<Candidate> {
    scan_message(directory)
        .ok()?
        .into_iter()
        .find(|row| row.height == requested)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_rows_borrow_each_owner_and_skip_invalid_suffixes() {
        let paths =
            ["7", "7", "", "18446744073709551616", "+", "0"].map(|s| format!("missing\0/{s}"));
        let reads = std::cell::Cell::new(0);
        let (accepted, rejected) = scan_markers(&paths, || reads.set(reads.get() + 1));
        assert_eq!(reads.get(), 6);
        assert!(accepted.is_empty());
        assert_eq!(rejected.len(), 3);
        for (row, owner) in rejected.into_iter().zip([0, 1, 5]) {
            assert!(std::ptr::eq(row, &paths[owner]));
        }
    }
}
