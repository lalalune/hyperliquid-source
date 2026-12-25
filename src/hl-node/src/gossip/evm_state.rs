//! #115 live EVM checkpoint lifecycle. This state owns a mode-one
//! startup restore or a mode-zero copy reopened at a requested height.
use crate::checkpoint_root::evm_db_lt_hashes::{
    encode_lt_hashes_sidecar, read_lt_hashes_sidecar, rebuild_evm_lt_hashes,
};
use node115_abci::lt_hash::LtHashes;
use node115_db::{
    db_home::{CheckpointCandidate, CheckpointMode, DbHome, RestoreWrites, Staging, publish},
    owned_db_home::{OwnedDbDir, validate_owned_db_path},
    rocks_db::RocksDbShard::EvmState,
};
use node115_rocksdb_checkpoint::{
    NativeHub, OwnedHome, Snapshot, checkpoint_evm, checkpoint_evm_at,
};
use std::{fs, io, os::unix::fs::DirBuilderExt, path::Path, sync::Arc};

/// A read-only view of a restored native shard and its three in-memory
/// records. As in 0x38c2690, a valid cache can differ from a fresh rebuild.
pub struct NativeEvmState {
    hub: Arc<NativeHub>,
    hashes: LtHashes,
    pub selected: CheckpointCandidate,
    /// Diagnostic outcomes that do not decide admission in the native path.
    pub writes: RestoreWrites,
    pub sidecar: io::Result<()>,
}

/// Sidecar publication follows the checkpoint branch, even on a marker hit.
pub struct NativeEvmSnapshot {
    pub snapshot: Snapshot,
    pub sidecar: io::Result<()>,
}

fn save_hashes(base: &str, dir: &Path, hashes: &LtHashes) -> io::Result<()> {
    // 0x38c263b -> 0x422f030. The actual suffix selects pretty JSON.
    let bytes = encode_lt_hashes_sidecar(hashes).map_err(io::Error::other)?;
    let path = dir.join("lt_hashes.json");
    publish::ensure_dirs(&path)?;
    Staging::new(base).write_bytes_to_file(&bytes, &path, &mut publish::execute)
}

impl NativeEvmState {
    pub(crate) fn destination(root: &Path) -> io::Result<DbHome> {
        if !root.is_absolute() || root.file_name().is_none() || root.to_str().is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        validate_owned_db_path(root).map_err(|_| io::ErrorKind::InvalidInput)?;
        DbHome::new(root).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }

    // The caller reserves a fresh, disjoint live tree before entering here.
    pub(crate) fn restore_selected(
        live: &DbHome,
        selected: CheckpointCandidate,
        mode: CheckpointMode,
    ) -> io::Result<Self> {
        // 0x434bb4f or 0x3915ed5. Preparation and copy failures unwind.
        // Marker and height failures are disposed by the native builder.
        let (owned, writes) = OwnedHome::<true>::from_checkpoint(
            live,
            &selected,
            mode,
            |path| fs::remove_dir_all(path),
            publish::execute,
        )
        .unwrap();
        let hub = owned.into_hub(None);
        // 0x434bb73 and 0x3915ef4 read and refresh the *selected* directory.
        // A miss on any record rebuilds all three via the new live handle.
        let hashes = match read_lt_hashes_sidecar(&selected.path) {
            Ok(hashes) => hashes,
            Err(_) => rebuild_evm_lt_hashes(&hub.dbs[&EvmState])?,
        };
        let sidecar = save_hashes(&hub.home, &selected.path, &hashes);
        Ok(Self {
            hub,
            hashes,
            selected,
            writes,
            sidecar,
        })
    }

    pub fn live_home(&self) -> &Path {
        Path::new(&self.hub.home)
    }

    pub fn hashes(&self) -> &LtHashes {
        &self.hashes
    }

    pub fn scan_prefix(&self, prefix: &[u8]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.hub.dbs[&EvmState].scan_prefix(prefix)
    }

    /// 0x38c2e00. With no supplied path, use the live home's checkpoint
    /// directory for this height. A supplied path is used verbatim and
    /// replaces its EvmState even with a regular marker. The caller must
    /// own that private output and keep it disjoint from active databases.
    pub fn save(&self, height: u64, directory: Option<&Path>) -> io::Result<NativeEvmSnapshot> {
        OwnedDbDir::initialize_build_mode();
        let _checksums = self.hashes.checksums();
        let snapshot = match directory {
            Some(dir) => checkpoint_evm_at(&self.hub.dbs, dir)?,
            None => {
                let live = DbHome::new(self.live_home()).expect("validated native home");
                checkpoint_evm(&self.hub.dbs, &live, height, |_| {})?
            }
        };
        let sidecar = save_hashes(&self.hub.home, &snapshot.directory, &self.hashes);
        Ok(NativeEvmSnapshot { snapshot, sidecar })
    }

    /// 0x3915d30. Save, rescan the source home for exactly that height,
    /// and restore the selected row in mode zero. The destination must be a
    /// fresh sibling under a private parent on the same Linux filesystem.
    pub fn save_and_reopen(&self, height: u64, destination: &Path) -> io::Result<Self> {
        let live = Self::destination(destination)?;
        fs::DirBuilder::new().mode(0o700).create(destination)?;
        let _saved = self.save(height, None)?;
        let source = DbHome::new(self.live_home()).expect("validated native home");
        // The scan error and the missing row have separate unwraps.
        let selected = source
            .scan_checkpoints()
            .unwrap()
            .into_iter()
            .find(|row| row.height == height)
            .unwrap();
        Self::restore_selected(&live, selected, CheckpointMode::Zero)
    }
}
