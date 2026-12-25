//! The EVM state crate: callers of the scan and of the restore. Names are inferred.
use anyhow::Result;
use db::{db_home::*, owned_db_home::Owned};
pub mod maintenance;

/// Restore the newest checkpoint of another home.
pub fn restore_latest(from: &DbHome, home: DbHome) -> Result<Owned<DbHome>> {
    let rows = scan(from)?;
    Ok(restore(&rows[0], evm_pre::remove_stale(Owned::new(home)), false))
}

pub fn restore_row(row: &(String, u64), home: DbHome) -> Owned<DbHome> {
    restore(row, evm_pre::remove_stale(Owned::new(home)), true)
}

pub fn heights(home: &DbHome) -> Vec<u64> {
    scan(home).map(|rows| rows.into_iter().map(|r| r.1).collect()).unwrap_or_default()
}
