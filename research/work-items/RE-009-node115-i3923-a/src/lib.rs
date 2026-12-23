//! Daily archive transition for the inline short-input dispatch in #115.
use node115_abci::engine::{
    EvmCheckpointEntry, build_daily_evm_tar_command, plan_daily_evm_archive_completion,
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, PartialEq)]
pub enum Stop<E> {
    // Analysis boundary, never a native error.
    LargeSortRequired,
    Command(E),
}

pub trait ArchiveIo {
    type Error;
    /// Stage and final locations, respectively. Called only after selection.
    fn paths(&self, first: u64, last: u64) -> (PathBuf, PathBuf);
    fn run(&self, command: &Command) -> Result<(), Self::Error>;
    fn prepare(&self, destination: &Path) -> Result<(), Self::Error>;
    fn remove(&self, stage: &Path) -> Result<(), Self::Error>;
    fn promote(&self, stage: &Path, destination: &Path) -> Result<(), Self::Error>;
    fn mark(&self, path: &str) -> Result<(), Self::Error>;
}

/// Starts after the two scans. The returned strings are tar members, even
/// when subsequent best-effort publication or marker operations fail.
pub fn archive<I: ArchiveIo>(
    db: &Path,
    mut rows: Vec<EvmCheckpointEntry>,
    names: &BTreeSet<&str>,
    io: &I,
) -> Result<Vec<String>, Stop<I::Error>> {
    if rows.len() >= 21 {
        return Err(Stop::LargeSortRequired);
    }
    rows.sort_by_key(|r| r.height);
    rows.retain(|r| names.contains(r.height.to_string().as_str()));
    let Some(first) = rows.first() else {
        return Ok(Vec::new());
    };
    let (stage, destination) = io.paths(first.height, rows.last().unwrap().height);
    let heights: Vec<_> = rows.iter().map(|r| r.height).collect();
    let Some(command) = build_daily_evm_tar_command(db, &heights, &stage, &destination) else {
        return Ok(Vec::new());
    };
    let members = heights.iter().map(u64::to_string).collect();
    io.run(&command).map_err(Stop::Command)?;
    drop(io.prepare(&destination));
    let directories: Vec<_> = rows.iter().map(|r| &r.dir).collect();
    plan_daily_evm_archive_completion(&stage, &destination).finish_with_markers(
        &directories,
        || io.remove(&stage),
        || io.promote(&stage, &destination),
        |path| io.mark(path),
    );
    Ok(members)
}
