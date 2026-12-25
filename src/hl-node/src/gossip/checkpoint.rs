//! Native EVM snapshot receipt at #115 0x2ad8f6a..0x2ad9d9c.

use bincode_fork::ByteVec;
use node_runtime::{EvmCheckpointHome, EvmCheckpointStore};
use node115_db::db_home::{DbHome, Staging, publish};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use std::{io, path::Path};

/// Back the startup receiver with native RocksDB. The caller must exclusively
/// own the local tree. Receipt replaces an existing directory at the selected
/// height. Only a canonical height under the configured home may be removed.
pub struct NativeEvmCheckpointStore {
    home: DbHome,
    staging: Staging,
}

impl NativeEvmCheckpointStore {
    /// Use an absolute, private home as the staging base for marker writes.
    pub fn new(home: &EvmCheckpointHome) -> io::Result<Self> {
        let path = Path::new(&home.0);
        if !path.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            home: DbHome::new(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            staging: Staging::new(&home.0),
        })
    }

    fn height(&self, path: &str, suffix: &str) -> Result<u64, String> {
        let height = path
            .strip_suffix(suffix)
            .and_then(|p| p.rsplit_once('/'))
            .and_then(|(_, decimal)| decimal.parse::<u64>().ok())
            .filter(|&height| {
                let expected = self.home.checkpoint_dir_for_height(height);
                expected.to_str() == path.strip_suffix(suffix)
            });
        height.ok_or_else(|| "unexpected EVM checkpoint path".into())
    }
}

const MARKER: &str = "/CHECKPOINT_COMPLETE_EVMSTATE";

impl EvmCheckpointStore for NativeEvmCheckpointStore {
    type Database = NativeShardKvStore;

    fn is_dir(&mut self, path: &str) -> bool {
        self.height(path, "").is_ok() && Path::new(path).is_dir()
    }

    fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        let height = self.height(path, "")?;
        NativeShardKvStore::remove_evm_receipt(&self.home, height).map_err(|e| e.to_string())
    }

    fn open_evm(&mut self, path: &str) -> Result<Self::Database, String> {
        let height = self.height(path, "/EvmState")?;
        NativeShardKvStore::open_evm_receipt(&self.home, height).map_err(|e| e.to_string())
    }

    fn submit(
        &mut self,
        db: &mut Self::Database,
        batch: Vec<(ByteVec, ByteVec)>,
    ) -> Result<(), String> {
        db.put_page(batch.into_iter().map(|(k, v)| (k.0, v.0)))
            .map_err(|e| e.to_string())
    }

    fn compact_all(&mut self, db: &mut Self::Database) {
        db.compact_all();
    }

    fn is_file(&mut self, path: &str) -> bool {
        self.height(path, MARKER).is_ok() && Path::new(path).is_file()
    }

    fn write_empty_marker(&mut self, path: &str) -> Result<(), String> {
        let height = self.height(path, MARKER)?;
        if self.home.checkpoint_subdir().is_symlink()
            || self.home.checkpoint_dir_for_height(height).is_symlink()
        {
            return Err("unexpected EVM checkpoint symlink".into());
        }
        // 0x2ad9768 -> 0x1505a50 checks the marker before staging an empty
        // file. The receiver already made the regular-file check above.
        let marker = Path::new(path);
        publish::ensure_dirs(marker)
            .and_then(|()| {
                self.staging
                    .write_bytes_to_file(&[], marker, &mut publish::execute)
            })
            .map_err(|e| e.to_string())
    }
}
