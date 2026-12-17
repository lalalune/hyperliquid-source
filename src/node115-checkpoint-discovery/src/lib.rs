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

/// Scan an already-formatted checkpoint directory. The node returns a
/// nonempty vector of completed rows before a caller selects a height.
pub fn scan(directory: &Path) -> Result<Vec<Candidate>, ScanError> {
    if !directory.is_dir() {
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
    // The canonical paths stay live for the rejection diagnostic. At
    // 0x446932b each accepted row gets a separate length-sized copy.
    let paths: Vec<_> = heights
        .iter()
        .map(|height| directory.join(height.to_string()))
        .collect();
    let mut completed = Vec::new();
    for (height, path) in heights.into_iter().zip(&paths) {
        if path.join("CHECKPOINT_COMPLETE").is_file()
            || path.join("CHECKPOINT_COMPLETE_EVMSTATE").is_file()
        {
            completed.push(Candidate {
                height,
                path: path.clone(),
            });
        }
    }
    if completed.is_empty() {
        let rejected = paths
            .into_iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        return Err(ScanError::NoComplete(rejected));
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
    candidates(directory)
        .ok()?
        .into_iter()
        .find(|row| row.height == requested)
}
