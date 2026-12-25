//! Node #115 `db/src/db_home.rs` path validation, checkpoint discovery,
//! lifecycle planning, restore copy command preparation, and replica end-height reader.
//!
//! Binary anchors (`RE-009-node115-db-crate-map`):
//! - `0x44699c0..0x4469bd8` & `0x5a007c0..0x5a00af9` (`db_home.rs:85:13`):
//!   `"EvmState"` & `"db_home contains db_bundle in path: "` validation.
//! - `0x25d3f20..0x25d4cab`, `0x4468e30..0x44699c0`, `0x59ffa30..0x5a007bb` (`db_home.rs:21:24`):
//!   checkpoint directory discovery (`node115-checkpoint-discovery`).

use crate::rocks_db::RocksDbShard;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

pub use node115_checkpoint_discovery::{Candidate as CheckpointCandidate, ScanError, candidates, find_checkpoint};
pub use node115_checkpoint_plan::{CheckpointMode, CheckpointPlan, plan as checkpoint_plan};
pub use node115_replica_end_height::{
    Error as ReplicaHeightError, directory_end_height, latest_end_height,
};
pub use node115_restore_copy::prepare_first_copy;

mod checkpoint;
mod exact;
pub use checkpoint::CheckpointHome;

#[path = "../../node115-base/src/metadata_probe.rs"]
mod metadata_probe;
mod maintenance;
mod retention;
pub use retention::checkpoint_removal_paths;

mod restore;
pub use restore::{COPY_HEIGHT_FILE, RestoreCopyOutcome, RestoreFailure, RestoreWrites};

pub mod publish;
pub use publish::Staging;

/// Subdirectory name checked at `0x4469a72` (`rodata 0x459a58`) and `node115-restore-copy`.
pub const EVM_STATE_SUBDIR: &str = "EvmState";

/// Checkpoint container subdirectory formatted at `0x44683a8` (`db_home.rs:286..317`, rodata `0x434739`).
pub const CHECKPOINT_SUBDIR: &str = "checkpoint";

/// LT-hashes companion metadata filename formatted at `0x446857f` / `0x44685d9` (rodata `0x44f3c9`).
pub const LT_HASHES_FILENAME: &str = "lt_hashes.json";

/// Exact 74 contiguous `Exchange` struct field offsets captured into `[rsp+0x128..=rsp+0x370]`
/// for ABCI state-root hashing in both live (`0x269a1b0`) and slow (`0x4e34ce0`) node #115 engines.
pub const EXCHANGE_ROOT_CAPTURE_OFFSETS: [u16; 74] = [
    0x0000, 0x07c0, 0x0080, 0x07d8, 0x0968, 0x0b9a, 0x0b98, 0x09f8,
    0x0670, 0x0b78, 0x0a78, 0x09b0, 0x0a18, 0x0b99, 0x0b90, 0x0a38,
    0x3ac0, 0x3ad8, 0x3af0, 0x4158, 0x4168, 0x3c58, 0x41e8, 0x0ba0,
    0x3f08, 0x0d88, 0x4200, 0x4220, 0x10e8, 0x4178, 0x4288, 0x4294,
    0x4228, 0x3ce8, 0x3f88, 0x4188, 0x3fa8, 0x3fc8, 0x42ac, 0x4230,
    0x4238, 0x10f8, 0x4240, 0x3a00, 0x3a40, 0x3a80, 0x1108, 0x3d40,
    0x4198, 0x3ff8, 0x4018, 0x4038, 0x37e0, 0x42ad, 0x4058, 0x40a0,
    0x40c0, 0x41a8, 0x41d8, 0x4250, 0x42a0, 0x42ae, 0x4268, 0x37f0,
    0x4138, 0x42af, 0x3830, 0x3d78, 0x3858, 0x42b0, 0x4270, 0x3d98,
    0x3e50, 0x3908,
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DbHomeError {
    ContainsDbBundle { path: PathBuf, shard: RocksDbShard },
}

impl fmt::Display for DbHomeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContainsDbBundle { shard, .. } => {
                write!(f, "db_home contains db_bundle in path: {shard:?}")
            }
        }
    }
}

impl std::error::Error for DbHomeError {}

/// 0x452470c checks EvmState only. At 0x57c65df either core shard
/// checks Exchange first and then Rpc. The native panic becomes a typed error.
pub(crate) fn check_shard_home(path: &Path, shard: RocksDbShard) -> Result<(), DbHomeError> {
    use RocksDbShard::{EvmState, Exchange, Rpc};
    let group: &[RocksDbShard] = match shard {
        EvmState => &[EvmState],
        Exchange | Rpc => &[Exchange, Rpc],
    };
    let rendered = path.to_str();
    for &candidate in group {
        let name = candidate.dir_name();
        let found = match rendered {
            Some(dir) => dir.contains(name),
            None => path
                .as_os_str()
                .as_encoded_bytes()
                .windows(name.len())
                .any(|w| w == name.as_bytes()),
        };
        if found {
            return Err(DbHomeError::ContainsDbBundle {
                path: path.to_path_buf(),
                shard: candidate,
            });
        }
    }
    Ok(())
}

/// A shared offline home must be usable by both open paths.
pub fn validate_db_home_path(path: &Path) -> Result<PathBuf, DbHomeError> {
    check_shard_home(path, RocksDbShard::Exchange)?;
    check_shard_home(path, RocksDbShard::EvmState)?;
    Ok(path.to_path_buf())
}

/// Verified offline handle over a `DbHome` directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DbHome {
    root: PathBuf,
}

impl DbHome {
    pub fn new(root: &Path) -> Result<Self, DbHomeError> {
        Ok(Self {
            root: validate_db_home_path(root)?,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn evm_state_dir(&self) -> PathBuf {
        self.root.join(EVM_STATE_SUBDIR)
    }

    pub fn checkpoint_subdir(&self) -> PathBuf {
        match self.root.to_str() {
            Some(home) if !home.is_empty() => format!("{home}/checkpoint").into(),
            _ => self.root.join(CHECKPOINT_SUBDIR),
        }
    }

    pub fn checkpoint_dir_for_height(&self, height: u64) -> PathBuf {
        match self.root.to_str() {
            Some(home) if !home.is_empty() => CheckpointHome(home.to_owned()).path(height),
            // Keep empty fixture homes relative and preserve non-UTF-8 Unix paths.
            _ => self.checkpoint_subdir().join(height.to_string()),
        }
    }

    pub fn lt_hashes_path(&self, height: u64) -> PathBuf {
        self.checkpoint_dir_for_height(height).join(LT_HASHES_FILENAME)
    }

    /// Exact-height and latest scans both format "{home}/checkpoint" before listing.
    /// Only the standalone candidates and find_checkpoint functions take the outer directory.
    pub fn discover_checkpoints(&self) -> io::Result<Vec<CheckpointCandidate>> {
        match self.scan_checkpoints() {
            Ok(rows) => Ok(rows),
            Err(ScanError::Listing(error)) => Err(error),
            Err(_) => Ok(Vec::new()),
        }
    }

    pub fn find_checkpoint_at(&self, height: u64) -> Option<CheckpointCandidate> {
        exact::select(
            || node115_checkpoint_discovery::scan_message_with_mode(
                &self.checkpoint_subdir(),
                crate::owned_db_home::OwnedDbDir::initialize_build_mode,
            ),
            height,
            crate::owned_db_home::OwnedDbDir::initialize_build_mode,
        )
    }

    pub fn prepare_evm_restore_command(
        &self,
        selected_checkpoint_dir: &Path,
    ) -> io::Result<Command> {
        node115_restore_copy::prepare_first_copy_with_mode(
            selected_checkpoint_dir,
            &self.root,
            crate::owned_db_home::OwnedDbDir::initialize_build_mode,
        )
    }

    /// Prepare the second mode-1 copy after the historical tree was restored to the live home.
    /// A typed marker resolving to a regular file skips the source and destination checks.
    /// An unmarked backup with an existing destination returns AlreadyExists.
    pub fn prepare_checkpoint_backup(
        &self,
        selected: &CheckpointCandidate,
    ) -> io::Result<Option<Command>> {
        let checkpoint = self.checkpoint_dir_for_height(selected.height);
        let marker =
            crate::rocks_db::RocksDbShard::EvmState.checkpoint_complete_marker_path(&checkpoint);
        let initialize = crate::owned_db_home::OwnedDbDir::initialize_build_mode;
        // 0x4468494 and 0x1502920 decide the kind on a second lookup.
        if metadata_probe::is_file(&marker, initialize) {
            return Ok(None);
        }

        let source = Self::checked_evm_source(selected)?;
        let destination = checkpoint.join(EVM_STATE_SUBDIR);
        match fs::symlink_metadata(&destination) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "checkpoint backup destination already exists: {}",
                        destination.display()
                    ),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        Self::evm_copy_command(&source, &destination).map(Some)
    }

    fn checked_evm_source(selected: &CheckpointCandidate) -> io::Result<PathBuf> {
        let initialize = crate::owned_db_home::OwnedDbDir::initialize_build_mode;
        let mut source = selected.path.as_os_str().to_os_string();
        source.push("/EvmState");
        if !metadata_probe::is_dir(Path::new(&source), initialize) {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                restore::LimitedDisplay(format_args!("copy_dir_with_options {}", Path::new(&source).display()))
                    .to_string(),
            ));
        }
        Ok(source.into())
    }

    fn evm_copy_command(source: &Path, destination: &Path) -> io::Result<Command> {
        node115_restore_copy::ensure_parent(
            destination,
            crate::owned_db_home::OwnedDbDir::initialize_build_mode,
        )?;
        let mut command = Command::new("cp");
        command.arg("-al").arg(source).arg(destination);
        Ok(command)
    }

    /// Complete result of the marker scan at 0x4468e30, before selection.
    pub fn scan_checkpoints(&self) -> Result<Vec<CheckpointCandidate>, ScanError> {
        node115_checkpoint_discovery::scan_with_mode(
            &self.checkpoint_subdir(),
            crate::owned_db_home::OwnedDbDir::initialize_build_mode,
        )
    }

    /// Select the first row satisfying the caller's optional payload check.
    /// Use scan_checkpoints to retain the native path lists on failure.
    pub fn load_latest_checkpoint(
        &self,
        required_subdir: Option<&str>,
    ) -> Result<CheckpointCandidate, LoadLatestCheckpointError> {
        self.load_latest_checkpoint_where(|path| {
            required_subdir.is_none_or(|subdir| path.join(subdir).exists())
        })
    }

    /// Select the newest completed checkpoint, then require its regular payload file.
    ///
    /// This is the reconstructed local startup policy. The native scanners
    /// establish marker-complete row discovery, but do not establish native #115
    /// missing-payload fallback behavior at this boundary.
    pub fn load_latest_checkpoint_with_payload_file(
        &self,
        filename: &str,
    ) -> Result<CheckpointCandidate, LoadLatestCheckpointError> {
        let selected = self.load_latest_checkpoint(None)?;
        if selected.path.join(filename).is_file() {
            Ok(selected)
        } else {
            Err(LoadLatestCheckpointError::UnableToLoadAnyCurrentCheckpoint {
                dir: self.checkpoint_subdir(),
            })
        }
    }

    fn load_latest_checkpoint_where(
        &self,
        has_payload: impl Fn(&Path) -> bool,
    ) -> Result<CheckpointCandidate, LoadLatestCheckpointError> {
        use LoadLatestCheckpointError as LoadError;
        let dir = self.checkpoint_subdir();
        let rows = match self.scan_checkpoints() {
            Ok(rows) => rows,
            Err(ScanError::Listing(e)) => return Err(LoadError::Io(e)),
            Err(ScanError::Missing(dir)) => return Err(LoadError::OuterDirDoesNotExist { dir }),
            Err(ScanError::NoHeights(_)) => return Err(LoadError::NoCheckpointsToLoad { dir }),
            Err(ScanError::NoComplete(_)) => {
                return Err(LoadError::UnableToLoadAnyCurrentCheckpoint { dir });
            }
        };
        rows.into_iter()
            .find(|row| has_payload(&row.path))
            .ok_or(LoadError::UnableToLoadAnyCurrentCheckpoint { dir })
    }
}

/// Directory-only error view retained for callers of the latest-row helpers.
#[derive(Debug)]
pub enum LoadLatestCheckpointError {
    OuterDirDoesNotExist { dir: PathBuf },
    NoCheckpointsToLoad { dir: PathBuf },
    UnableToLoadAnyCurrentCheckpoint { dir: PathBuf },
    Io(io::Error),
}

impl fmt::Display for LoadLatestCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OuterDirDoesNotExist { dir } => {
                write!(f, "checkpoint outer dir does not exist {}", dir.display())
            }
            Self::NoCheckpointsToLoad { dir } => {
                write!(f, "no checkpoints to load: {}", dir.display())
            }
            Self::UnableToLoadAnyCurrentCheckpoint { dir } => {
                write!(
                    f,
                    "unable to load any current checkpoint from {}",
                    dir.display()
                )
            }
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}
