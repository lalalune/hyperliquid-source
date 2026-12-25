//! Count maintenance at 0x38c51f0, with injected removal and clock.
use super::{DbHome, ScanError, checkpoint_removal_paths};
use std::{io, path::Path, time::Duration};

// Share the default schedule at 0x1561629. The RocksDB-specific
// remove_stale entry point is unused in this offline projection.
#[allow(dead_code)]
#[path = "../../rocksdb-checkpoint/retry.rs"]
mod retry;

impl DbHome {
    /// Visit the count-based removal tail. The callback represents one
    /// attempt. Only discovery errors propagate to the maintenance caller.
    pub fn prune_checkpoints_with(
        &self,
        keep: usize,
        mut remove: impl FnMut(&Path) -> io::Result<()>,
        mut sleep: impl FnMut(Duration),
    ) -> Result<(), ScanError> {
        let paths = checkpoint_removal_paths(self.scan_checkpoints()?, keep);
        for path in paths {
            // 0x38c54e6 checks each occurrence, including repeated paths.
            // 0x38c551d drops an exhausted retry error and continues.
            if super::metadata_probe::is_dir(
                &path,
                crate::owned_db_home::OwnedDbDir::initialize_build_mode,
            ) {
                let _ = retry::retry(|| remove(&path), &mut sleep);
            }
        }
        Ok(())
    }
}
