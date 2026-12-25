//! Native receipt backend for node_runtime::EvmCheckpointHome.
//! The caller owns a trusted, exclusive local checkpoint tree.
use node_runtime::{EvmCheckpointHome, EvmCheckpointStore, bincode_fork::ByteVec};
use rocksdb::{DB, Options, WriteBatch};
use std::{fs, path::Path};

/// Bind recursive cleanup and publication to one selected height.
pub struct NativeReceipt {
    directory: String,
}

impl NativeReceipt {
    pub fn new(home: &EvmCheckpointHome, height: u64) -> Self {
        Self {
            directory: home.directory(height),
        }
    }

    fn check(&self, path: &str, suffix: &str) -> Result<(), String> {
        if path.strip_prefix(&self.directory) == Some(suffix) {
            Ok(())
        } else {
            Err("unexpected checkpoint path".into())
        }
    }
}

const MARKER: &str = "/CHECKPOINT_COMPLETE_EVMSTATE";

impl EvmCheckpointStore for NativeReceipt {
    type Database = DB;

    fn is_dir(&mut self, path: &str) -> bool {
        path == self.directory && Path::new(path).is_dir()
    }

    fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        self.check(path, "")?;
        fs::remove_dir_all(path).map_err(|e| e.to_string())
    }

    fn open_evm(&mut self, path: &str) -> Result<DB, String> {
        self.check(path, "/EvmState")?;
        let mut options = Options::default();
        options.create_if_missing(true);
        options.prepare_for_bulk_load();
        DB::open(&options, path).map_err(|e| e.to_string())
    }

    fn submit(&mut self, db: &mut DB, batch: Vec<(ByteVec, ByteVec)>) -> Result<(), String> {
        let mut writes = WriteBatch::default();
        for (key, value) in batch {
            writes.put(key.0, value.0);
        }
        db.write(writes).map_err(|e| e.to_string())
    }

    fn compact_all(&mut self, db: &mut DB) {
        db.compact_range::<&[u8], &[u8]>(None, None);
    }

    fn is_file(&mut self, path: &str) -> bool {
        self.check(path, MARKER).is_ok() && Path::new(path).is_file()
    }

    fn write_empty_marker(&mut self, path: &str) -> Result<(), String> {
        self.check(path, MARKER)?;
        fs::create_dir_all(&self.directory).map_err(|e| e.to_string())?;
        fs::write(path, []).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests;
