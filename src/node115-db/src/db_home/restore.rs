//! Offline reconstruction of the two EVM restore modes at 0x44681e0.
use super::publish::{self, OutputTag, Staging};
use super::{CheckpointCandidate, CheckpointMode, DbHome, LT_HASHES_FILENAME};
use crate::owned_db_home::OwnedDbDir;
use crate::rocks_db::RocksDbShard;
use std::{
    fs, io,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Command, ExitStatus},
    thread,
    time::Duration,
};

#[path = "../../../node115-base/src/limited_display.rs"]
mod limited_display;
pub(super) use limited_display::LimitedDisplay;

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

#[derive(Debug)]
struct HomeCreationError(std::path::PathBuf, io::Error);

impl std::fmt::Display for HomeCreationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ensure_dirs {}: {}", self.0.display(), self.1)
    }
}

impl std::error::Error for HomeCreationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.1)
    }
}

/// A fatal restore edge represented as data so offline callers can inspect it.
#[derive(Debug)]
pub enum RestoreFailure {
    CreateHome(io::Error),
    PrepareLive(io::Error),
    LiveCopy(io::Error),
    Backup(io::Error),
    Sidecar(io::Error),
}

impl RestoreFailure {
    /// Line and column of the caller's unwrap in db/src/db_home.rs.
    pub fn unwrap_location(&self) -> Option<(u32, u32)> {
        match self {
            Self::CreateHome(_) => Some((286, 44)),
            Self::PrepareLive(_) | Self::LiveCopy(_) => Some((291, 88)),
            Self::Backup(_) => Some((302, 106)),
            Self::Sidecar(_) => Some((310, 34)),
        }
    }

    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::CreateHome(e)
            | Self::PrepareLive(e)
            | Self::LiveCopy(e)
            | Self::Backup(e)
            | Self::Sidecar(e) => e,
        }
    }
}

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
        copy_tree: impl FnMut(Command) -> io::Result<()>,
        publish: impl FnMut(Command) -> io::Result<()>,
        sleep: impl FnMut(Duration),
    ) -> io::Result<RestoreWrites> {
        self.replay_evm_checkpoint(selected, mode, staging, copy_tree, publish, sleep)
            .map_err(RestoreFailure::into_io_error)
    }

    /// Replay the same staged restore, retaining the fatal caller edge.
    /// Marker and height failures stay in RestoreWrites. The supplied callbacks
    /// control all command execution, including publication.
    pub fn replay_evm_checkpoint<N: FnMut() -> String>(
        &self,
        selected: &CheckpointCandidate,
        mode: CheckpointMode,
        staging: &mut Staging<N>,
        copy_tree: impl FnMut(Command) -> io::Result<()>,
        mut publish: impl FnMut(Command) -> io::Result<()>,
        sleep: impl FnMut(Duration),
    ) -> Result<RestoreWrites, RestoreFailure> {
        self.restore_using(selected, mode, copy_tree, sleep, |_, path, data| {
            staging.write_bytes_to_file(data, path, &mut publish)
        })
    }

    /// Run the restore with the #115 runner 0x1535fd0 for every command.
    /// Each `cp -al` from 0x15028f0 uses output tag 2 (stored at 0x1502a75),
    /// so its output goes to `{base}/tmp/shell_rs_out/{name}` and is removed
    /// only when the copy succeeds, and `build_mode` is forced before the
    /// spawn. Each `mv` from 0x1502da0 uses tag 0 (stored at 0x1502e81) and
    /// discards output. Names come from `staging` in call order: one per
    /// copy, then two per staged write (the staged file and the move's
    /// output path). A failed copy keeps its output file and stops the
    /// sequence with the runner's error text.
    pub fn run_evm_checkpoint_restore<N: FnMut() -> String>(
        &self,
        selected: &CheckpointCandidate,
        mode: CheckpointMode,
        staging: &mut Staging<N>,
        sleep: impl FnMut(Duration),
    ) -> Result<RestoreWrites, RestoreFailure> {
        let staging = std::cell::RefCell::new(staging);
        self.restore_using(
            selected,
            mode,
            |command| {
                staging
                    .borrow_mut()
                    .run_tagged(command, OutputTag::CaptureForcingBuildMode)
            },
            sleep,
            |_, path, data| {
                staging
                    .borrow_mut()
                    .write_bytes_to_file(data, path, &mut publish::run_discarding)
            },
        )
    }

    /// Replay the #115 temporary write and move stages for a configured home.
    /// Supply fresh basenames from the name generator (0x1501360). The caller
    /// receives both cp and mv argument vectors, with no shell execution here.
    /// As in the target, failure to prepare the preferred temporary directory
    /// can cause a second attempt under /tmp.
    pub fn restore_evm_checkpoint_with_publication(
        &self,
        selected: &CheckpointCandidate,
        mode: CheckpointMode,
        configured_home: &str,
        mut generated_name: impl FnMut() -> String,
        run: impl FnMut(Command) -> io::Result<()>,
        sleep: impl FnMut(Duration),
    ) -> io::Result<RestoreWrites> {
        self.restore_using(selected, mode, run, sleep, |run, path, data| {
            // touch and savep each check the destination before 0x15024a0.
            ensure_parent(path)?;
            let name = generated_name();
            if name.is_empty() || name.contains('/') || matches!(name.as_str(), "." | "..") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected a generated basename",
                ));
            }
            let tmp = temporary_path(configured_home, &name, ensure_parent);
            fs::write(&tmp, data).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("write_bytes_to_file {tmp}, {}: {e}", path.display()),
                )
            })?;
            ensure_parent(path)?;
            if !Path::new(&tmp).exists() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    LimitedDisplay(format_args!("mv {tmp}")).to_string(),
                ));
            }
            let mut command = Command::new("mv");
            command
                .arg(tmp)
                .arg(path)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            run(command)
        })
        .map_err(RestoreFailure::into_io_error)
    }

    fn restore_using<R: FnMut(Command) -> io::Result<()>>(
        &self,
        selected: &CheckpointCandidate,
        mode: CheckpointMode,
        mut run: R,
        sleep: impl FnMut(Duration),
        mut publish: impl FnMut(&mut R, &Path, &[u8]) -> io::Result<()>,
    ) -> Result<RestoreWrites, RestoreFailure> {
        // 0x44682d8 precedes both modes and has its own unwrap at 286:44.
        let initialize = OwnedDbDir::initialize_build_mode;
        initialize();
        if !super::metadata_probe::is_dir(self.root(), initialize) {
            fs::create_dir_all(self.root()).map_err(|error| {
                RestoreFailure::CreateHome(io::Error::new(
                    error.kind(),
                    HomeCreationError(self.root().to_owned(), error),
                ))
            })?;
        }
        // Both 0x4468379 and 0x4468700 use 291:88 for the copy helper.
        let live = Self::checked_evm_source(selected)
            .and_then(|source| Self::evm_copy_command(&source, self.root()))
            .map_err(RestoreFailure::PrepareLive)?;
        run(live).map_err(RestoreFailure::LiveCopy)?;
        let mut marker = None;
        if mode == CheckpointMode::Checkpoint {
            let dir = self.checkpoint_dir_for_height(selected.height);
            let complete = RocksDbShard::EvmState.checkpoint_complete_marker_path(&dir);
            if !is_file(&complete) {
                run(node115_restore_copy::prepare_checkpoint_copy_with_mode(
                    &selected.path,
                    &dir,
                    OwnedDbDir::initialize_build_mode,
                )
                .map_err(RestoreFailure::Backup)?)
                .map_err(RestoreFailure::Backup)?;
                // 0x1505a50 probes again after the copy and preserves existing files.
                if !is_file(&complete) {
                    marker = Some(publish(&mut run, &complete, &[]));
                }
                OwnedDbDir::initialize_build_mode(); // 0x4468546, including touch failure.
                let hashes = selected.path.join(LT_HASHES_FILENAME);
                if is_file(&hashes) {
                    copy_sidecar(&hashes, &dir, sleep).map_err(RestoreFailure::Sidecar)?;
                }
            }
        }
        let height = publish(
            &mut run,
            &self.root().join(COPY_HEIGHT_FILE),
            selected.height.to_string().as_bytes(),
        );
        OwnedDbDir::initialize_build_mode(); // 0x44687b4, including height failure.
        Ok(RestoreWrites { marker, height })
    }
}

fn is_file(path: &Path) -> bool {
    node115_restore_copy::is_file(path, OwnedDbDir::initialize_build_mode)
}

fn ensure_parent(path: &Path) -> io::Result<()> {
    node115_restore_copy::ensure_parent(path, OwnedDbDir::initialize_build_mode)
}

// 0x1502f90 retains the preferred path across both fallible checks.
// The fallback embeds the entire first path, including a leading slash.
fn temporary_path(
    home: &str,
    name: &str,
    mut ensure: impl FnMut(&Path) -> io::Result<()>,
) -> String {
    let preferred = format!("{home}/tmp/fu_write_string_to_file_tmp/{name}");
    if ensure(Path::new(&preferred)).is_err() {
        let fallback = format!("/tmp/{preferred}");
        if ensure(Path::new(&fallback)).is_ok() {
            return fallback;
        }
    }
    preferred
}

#[test]
fn temporary_path_preserves_the_complete_first_name_across_both_failures() {
    let preferred = "/home//tmp/fu_write_string_to_file_tmp/12_34";
    let fallback = "/tmp//home//tmp/fu_write_string_to_file_tmp/12_34";
    for (failed, expected) in [(0, preferred), (1, fallback), (2, preferred)] {
        let mut calls = Vec::new();
        let actual = temporary_path("/home/", "12_34", |path| {
            calls.push(path.to_str().unwrap().to_owned());
            if calls.len() <= failed {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        });
        assert_eq!(actual, expected);
        assert_eq!(calls, [preferred, fallback][..(failed + 1).min(2)]);
    }
}

// 0x1505de0 checks the source again and prepares the destination parent
// once. The explicit slice at 0x465a18 overrides the removal delays.
fn copy_sidecar(
    source: &Path,
    directory: &Path,
    mut sleep: impl FnMut(Duration),
) -> io::Result<()> {
    if !is_file(source) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            LimitedDisplay(format_args!(
                "copy_file: source file {} doesn't exist",
                source.display()
            ))
            .to_string(),
        ));
    }
    let destination = directory.join(LT_HASHES_FILENAME);
    ensure_parent(&destination)?;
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

#[test]
fn sidecar_recheck_reports_the_source_before_creating_the_destination() {
    let parent = std::env::temp_dir().join(format!("hl115-sidecar-{}", std::process::id()));
    let source = parent.join(LT_HASHES_FILENAME);
    let destination = parent.join("archive");
    fs::create_dir(&parent).unwrap();
    fs::write(&source, []).unwrap();
    assert!(is_file(&source));
    fs::remove_file(&source).unwrap();
    let error =
        copy_sidecar(&source, &destination, |_| panic!("no retries on preflight")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(
        error.to_string(),
        format!("copy_file: source file {} doesn't exist", source.display())
    );
    assert!(!destination.exists());
    fs::remove_dir(parent).unwrap();
}
