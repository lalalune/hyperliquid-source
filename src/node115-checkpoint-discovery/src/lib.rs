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

#[path = "../../node115-base/src/numeric_paths.rs"]
mod numeric_paths;

// Standalone callers lack an OwnedDbDir. DbHome supplies its own shared
// initializer for the same state word at 0x64f01d8.
#[allow(dead_code)]
#[path = "../../node115-base/src/build_mode.rs"]
mod build_mode;

fn standalone_mode() {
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

/// Scan an already-formatted checkpoint directory. The node returns a
/// nonempty vector of completed rows before a caller selects a height.
pub fn scan(directory: &Path) -> Result<Vec<Candidate>, ScanError> {
    scan_with_mode(directory, standalone_mode)
}

#[path = "../../node115-base/src/metadata_probe.rs"]
mod metadata_probe;

/// Scan using the database owner's shared argument cache initializer.
/// A rejected marker pair observes the cache twice, at 0x4469394 and
/// 0x446939e. A successful scan observes it once more at 0x4469473.
pub fn scan_with_mode(
    directory: &Path,
    initialize: impl Fn(),
) -> Result<Vec<Candidate>, ScanError> {
    if !metadata_probe::is_dir(directory, &initialize) {
        return Err(ScanError::Missing(directory.to_owned()));
    }
    // DbHome always appends "/checkpoint". For the lower-level Path API
    // keep read_dir and numeric_paths on the same prefix even with trailing
    // separators. An empty prefix after trimming denotes the root.
    let base = directory.to_str().map(|s| s.trim_end_matches('/'));
    let listed = match base {
        Some("") => Path::new("/"),
        Some(path) => Path::new(path),
        None => directory,
    };
    let rows: Vec<_> = fs::read_dir(listed)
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
    // 0x4468fa4 clones the original set for the diagnostic. The call at
    // 0x4468ff1 normalizes aliases before any marker probe. A non-UTF-8
    // parent cannot have yielded a valid full name through admit_listing.
    let Some(parent) = base else {
        return Err(ScanError::NoHeights(paths));
    };
    let mut canonical = numeric_paths::numeric_paths(paths.clone(), parent, None);
    if canonical.is_empty() {
        return Err(ScanError::NoHeights(paths));
    }
    canonical.reverse();
    let mut completed = Vec::new();
    for name in &canonical {
        let Some(height) = name.rsplit('/').next().and_then(|s| s.parse().ok()) else {
            continue;
        };
        let path = Path::new(name);
        let marker = |filename: &str| metadata_probe::is_file(&path.join(filename), &initialize);
        if marker("CHECKPOINT_COMPLETE") || marker("CHECKPOINT_COMPLETE_EVMSTATE") {
            completed.push(Candidate {
                height,
                path: path.to_owned(),
            });
        } else {
            initialize();
            initialize();
        }
    }
    if completed.is_empty() {
        return Err(ScanError::NoComplete(canonical));
    }
    initialize();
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
    find_with_mode(directory, requested, standalone_mode)
}

/// The exact selector at 0x4468c20 observes the state before scanning
/// and again on the error arm. A successful scan can still miss the height.
pub fn find_with_mode(
    directory: &Path,
    requested: u64,
    initialize: impl Fn(),
) -> Option<Candidate> {
    initialize();
    match scan_with_mode(directory, &initialize) {
        Ok(rows) => rows.into_iter().find(|row| row.height == requested),
        Err(_error) => {
            initialize();
            None
        }
    }
}
