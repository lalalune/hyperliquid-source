//! Offline reconstruction of the two EVM restore modes at 0x44681e0.
use super::{CheckpointCandidate, CheckpointMode, DbHome, LT_HASHES_FILENAME};
use crate::rocks_db::{RocksDbShard, write_bytes_atomic};
use std::{fs, io, path::Path, process::Command, thread, time::Duration};

pub const COPY_HEIGHT_FILE: &str = "cp_checkpoint_height";

/// The caller discards returned marker and height errors at 0x446852f and
/// 0x446879f. Retain them for offline inspection without changing the branch.
#[derive(Debug)]
pub struct RestoreWrites {
    pub marker: Option<io::Result<()>>,
    pub height: io::Result<()>,
}

impl DbHome {
    /// Restore a selected row into a prepared offline fixture. The caller
    /// supplies directory copying so this API never launches a process itself.
    /// The live EvmState directory must already have been cleared by the caller.
    /// A failed copy stops the sequence. Earlier writes are not rolled back.
    pub fn restore_evm_checkpoint(
        &self,
        selected: &CheckpointCandidate,
        mode: CheckpointMode,
        copy_tree: impl FnMut(Command) -> io::Result<()>,
    ) -> io::Result<RestoreWrites> {
        self.restore_evm_checkpoint_with_sleep(selected, mode, copy_tree, thread::sleep)
    }

    /// Supply an offline clock for the sidecar retry waits. Directory commands
    /// and marker publication do not use the copy_file schedule.
    pub fn restore_evm_checkpoint_with_sleep(
        &self,
        selected: &CheckpointCandidate,
        mode: CheckpointMode,
        mut copy_tree: impl FnMut(Command) -> io::Result<()>,
        sleep: impl FnMut(Duration),
    ) -> io::Result<RestoreWrites> {
        let live = self.prepare_evm_restore_command(&selected.path)?;
        copy_tree(live)?;
        let mut marker = None;
        if mode == CheckpointMode::Checkpoint {
            let dir = self.checkpoint_dir_for_height(selected.height);
            let complete = RocksDbShard::EvmState.checkpoint_complete_marker_path(&dir);
            if !complete.is_file() {
                copy_tree(node115_restore_copy::prepare_checkpoint_copy(
                    &selected.path,
                    &dir,
                )?)?;
                // 0x1505a50 probes again after the copy and preserves existing files.
                if !complete.is_file() {
                    marker = Some(write_bytes_atomic(&complete, &[]));
                }
                let hashes = selected.path.join(LT_HASHES_FILENAME);
                if hashes.is_file() {
                    copy_sidecar(&hashes, &dir, sleep)?;
                }
            }
        }
        let height = write_bytes_atomic(
            &self.root().join(COPY_HEIGHT_FILE),
            selected.height.to_string().as_bytes(),
        );
        Ok(RestoreWrites { marker, height })
    }
}

// 0x1505de0 checks the source again and prepares the destination parent
// once. The explicit slice at 0x465a18 overrides the removal delays.
fn copy_sidecar(
    source: &Path,
    directory: &Path,
    mut sleep: impl FnMut(Duration),
) -> io::Result<()> {
    if !source.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "checkpoint hash file unavailable",
        ));
    }
    if !directory.is_dir() {
        fs::create_dir_all(directory)?;
    }
    let destination = directory.join(LT_HASHES_FILENAME);
    let mut result = fs::copy(source, &destination);
    for seconds in [1, 5, 30] {
        if result.is_ok() {
            break;
        }
        sleep(Duration::from_secs(seconds));
        result = fs::copy(source, &destination);
    }
    result.map(|_| ())
}
