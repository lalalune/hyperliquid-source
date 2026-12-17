//! Offline reconstruction of the two EVM restore modes at 0x44681e0.
use super::publish::{self, Staging, ensure_dirs};
use super::{CheckpointCandidate, CheckpointMode, DbHome, LT_HASHES_FILENAME};
use crate::rocks_db::RocksDbShard;
use std::{
    fs, io,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    thread,
    time::Duration,
};

pub const COPY_HEIGHT_FILE: &str = "cp_checkpoint_height";

/// Outcome supplied by an offline copy runner for either restore destination.
/// The runner at 0x1535fd0 distinguishes an unsuccessful wait from a child
/// that was successfully reaped with nonzero status.
#[derive(Debug)]
pub enum RestoreCopyOutcome {
    SpawnError(io::Error),
    WaitError(io::Error),
    Status(ExitStatus),
}

impl RestoreCopyOutcome {
    /// Return this from the restore copy callback. Supply the final statement
    /// passed to `-c` (slot rsp+0x48), including redirection when present.
    /// This only formats diagnostics and never executes the statement.
    pub fn into_result(self, statement: &str) -> io::Result<()> {
        let message = match self {
            Self::SpawnError(error) => format!("spawn error {statement}: {error}"),
            Self::WaitError(error) => format!("wait error {statement}: {error}"),
            // 0x1536403 tests the entire wait status dword.
            Self::Status(status) if status.into_raw() == 0 => return Ok(()),
            Self::Status(_) => format!("Shell::wait_inner failed, cmd: {statement}"),
        };
        Err(io::Error::other(message))
    }
}

/// The caller discards returned marker and height errors at 0x446852f and
/// 0x446879f. Retain them for offline inspection without changing the branch.
/// A publication that fails after its staged write leaves the staged file.
#[derive(Debug)]
pub struct RestoreWrites {
    pub marker: Option<io::Result<()>>,
    pub height: io::Result<()>,
}

impl DbHome {
    /// Restore a selected row into a prepared offline fixture. The caller
    /// supplies directory copying. The marker and height are staged below
    /// this home's root and moved into place by running `mv` directly.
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
        copy_tree: impl FnMut(Command) -> io::Result<()>,
        sleep: impl FnMut(Duration),
    ) -> io::Result<RestoreWrites> {
        // The node stages below its configured base (global 0x64f06c0 + 0x18),
        // which a home path alone does not identify.
        let mut staging = Staging::new(self.root().to_string_lossy());
        self.restore_evm_checkpoint_staged(
            selected,
            mode,
            &mut staging,
            copy_tree,
            publish::execute,
            sleep,
        )
    }

    /// The caller supplies the staging base and names and runs every command:
    /// the `cp -al` copies through `copy_tree` and the `mv` publications of
    /// 0x1505a50 (marker) and 0x422f320 (height) through `publish`. This
    /// entry point never launches a process itself. A runner reporting raw
    /// outcomes can return [`RestoreCopyOutcome::into_result`] from `copy_tree`.
    pub fn restore_evm_checkpoint_staged<N: FnMut() -> String>(
        &self,
        selected: &CheckpointCandidate,
        mode: CheckpointMode,
        staging: &mut Staging<N>,
        mut copy_tree: impl FnMut(Command) -> io::Result<()>,
        mut publish: impl FnMut(Command) -> io::Result<()>,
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
                marker = staging.touch(&complete, &mut publish);
                let hashes = selected.path.join(LT_HASHES_FILENAME);
                if hashes.is_file() {
                    copy_sidecar(&hashes, &dir, sleep)?;
                }
            }
        }
        // 0x422f320 serializes the extensionless leaf as decimal digits and
        // prepares its parent. Its "/dev/null" and rmp arms cannot match.
        let path = self.copy_height_path();
        let height = ensure_dirs(&path).and_then(|()| {
            staging.write_bytes_to_file(selected.height.to_string().as_bytes(), &path, &mut publish)
        });
        Ok(RestoreWrites { marker, height })
    }

    /// Template 0x43aa84 joins the displayed home and the leaf with one slash.
    fn copy_height_path(&self) -> PathBuf {
        match self.root().to_str() {
            Some(home) if !home.is_empty() => format!("{home}/{COPY_HEIGHT_FILE}").into(),
            _ => self.root().join(COPY_HEIGHT_FILE),
        }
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
    for seconds in SIDECAR_DELAYS {
        if result.is_ok() {
            break;
        }
        sleep(Duration::from_secs(seconds));
        result = fs::copy(source, &destination);
    }
    result
        .map(|_| ())
        .map_err(|last| io::Error::new(last.kind(), SidecarCopyError(last)))
}

const SIDECAR_DELAYS: [u64; 3] = [1, 5, 30];

#[derive(Debug)]
struct SidecarCopyError(io::Error);

impl std::fmt::Display for SidecarCopyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 0x156144a formats the full delay slice and the most recent copy error.
        let times = SIDECAR_DELAYS
            .map(|seconds| format!("Duration({seconds}.0)"))
            .join(", ");
        write!(
            f,
            "sleep_retry retried copy_file for sleep times [{times}] last err {}",
            self.0
        )
    }
}

impl std::error::Error for SidecarCopyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
