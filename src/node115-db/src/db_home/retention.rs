//! Count-based maintenance at 0x38c51f0.
use node115_checkpoint_discovery::Candidate;
use std::cmp::Reverse;
use std::path::PathBuf;

/// Return paths in native visit order. Aliases consume separate keep slots
/// even when the canonical path also appears in the tail. No files are removed.
pub fn checkpoint_removal_paths(mut rows: Vec<Candidate>, keep: usize) -> Vec<PathBuf> {
    rows.sort_by_key(|row| Reverse(row.height));
    rows.into_iter().skip(keep).map(|row| row.path).collect()
}
