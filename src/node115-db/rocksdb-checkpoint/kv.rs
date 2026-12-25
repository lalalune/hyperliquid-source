//! Native RocksDB implementation of the integrated `node115-db` KV interface.

use node115_db::{
    db_home::DbHome,
    rocks_db::{DbWriteBatchOp, RocksDbShard, ShardKvStore},
};
use rocksdb::{DB, Direction, IteratorMode, Options, WriteBatch};
use std::{io, path::Path};

use crate::owned::options_for_shard;

impl crate::OwnedDatabase {
    /// #115 0x58287c0 takes ownership of a separate batch on every call.
    /// Archive forwarding uses a single put per batch with default write options.
    pub fn write_single(&self, key: &[u8], value: &[u8]) -> Result<(), rocksdb::Error> {
        let mut batch = WriteBatch::default();
        batch.put(key, value);
        self.write(batch)
    }
}

/// A native shard using the same cache, block and write-buffer profiles as the
/// existing owned native open path. The caller owns exclusive directory access.
pub struct NativeShardKvStore {
    db: DB,
    shard: RocksDbShard,
}

impl NativeShardKvStore {
    /// INFERRED #115 RE-012-peer-ingress. Scan a completed, private
    /// receipt without opening a writer or creating a missing shard.
    /// The consumer checks every visible row, including unexpected keys.
    pub fn visit_evm_receipt(
        home: &DbHome,
        height: u64,
        visit: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let shard = RocksDbShard::EvmState;
        let dir = home.checkpoint_dir_for_height(height);
        if !home.checkpoint_subdir().symlink_metadata()?.is_dir()
            || !dir.symlink_metadata()?.is_dir()
            || !shard
                .checkpoint_complete_marker_path(&dir)
                .symlink_metadata()?
                .is_file()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Self::visit_evm_state(&dir, visit)
    }

    /// INFERRED #115 RE-012-peer-ingress. Operator-supplied native
    /// checkpoints can place EvmState directly beside the state file.
    /// Gossip receipts must first pass visit_evm_receipt's marker check.
    pub fn visit_evm_state(
        dir: &Path,
        mut visit: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let shard = RocksDbShard::EvmState;
        shard.check_home(dir)?;
        let path = dir.join(shard.dir_name());
        // The Rust RocksDB binding calls create_dir_all even on a
        // read-only open. Require the existing path and CURRENT first.
        if !path.symlink_metadata()?.is_dir() || !path.join("CURRENT").symlink_metadata()?.is_file()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        for entry in std::fs::read_dir(&path)? {
            if entry?.file_type()?.is_symlink() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        let db =
            DB::open_for_read_only(&Options::default(), path, false).map_err(io::Error::other)?;
        for item in db.iterator(IteratorMode::Start) {
            let (key, value) = item.map_err(io::Error::other)?;
            visit(&key, &value)?;
        }
        Ok(())
    }

    pub fn open(db_home: &Path, shard: RocksDbShard) -> io::Result<Self> {
        shard.check_home(db_home)?;
        let options = options_for_shard(shard, None);
        let db = DB::open(&options, db_home.join(shard.dir_name())).map_err(io::Error::other)?;
        Ok(Self { db, shard })
    }

    /// Gossip receipt at 0x2ad9185..0x2ad926e uses the bulk loader, distinct
    /// from the live shard's block-cache profile. Only the default CF is open.
    pub fn open_evm_receipt(home: &DbHome, height: u64) -> io::Result<Self> {
        let shard = RocksDbShard::EvmState;
        let directory = home.checkpoint_dir_for_height(height);
        let path = directory.join(shard.dir_name());
        if home.checkpoint_subdir().is_symlink() || directory.is_symlink() || path.is_symlink() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut options = Options::default();
        options.create_if_missing(true);
        options.prepare_for_bulk_load();
        let db = DB::open(&options, path).map_err(io::Error::other)?;
        Ok(Self { db, shard })
    }

    /// Stage all raw pairs in wire order, then submit once (0x2adbd48).
    pub fn put_page(
        &mut self,
        rows: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> io::Result<()> {
        let mut batch = WriteBatch::default();
        for (key, value) in rows {
            batch.put(key, value);
        }
        self.db.write(batch).map_err(io::Error::other)
    }

    /// Done passes two null ranges to rocksdb_compact_range at 0x2ad965e.
    pub fn compact_all(&self) {
        self.db.compact_range::<&[u8], &[u8]>(None, None);
    }

    /// Ascending raw `(key, value)` scan starting at `prefix` until keys leave `prefix`.
    pub fn scan_prefix(&self, prefix: &[u8]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut rows = Vec::new();
        for item in self
            .db
            .iterator(IteratorMode::From(prefix, Direction::Forward))
        {
            let (key, value) = item.map_err(io::Error::other)?;
            if !key.starts_with(prefix) {
                break;
            }
            rows.push((key.into_vec(), value.into_vec()));
        }
        Ok(rows)
    }

    /// Discard one stale or failed receipt in an exclusively owned home.
    /// The receiver drops any open DB before entering the retry path.
    pub fn remove_evm_receipt(home: &DbHome, height: u64) -> io::Result<()> {
        if home.checkpoint_subdir().is_symlink() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let directory = home.checkpoint_dir_for_height(height);
        crate::retry::remove_stale(directory.to_str().ok_or(io::ErrorKind::InvalidInput)?)
    }

    fn check_family(&self, cf: &str) -> io::Result<()> {
        if self.shard.column_families().contains(&cf) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown column family `{cf}` for shard {:?}", self.shard),
            ))
        }
    }
}

impl ShardKvStore for NativeShardKvStore {
    fn get(&self, cf: &str, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        self.check_family(cf)?;
        self.db.get(key).map_err(io::Error::other)
    }

    fn keys(&self, cf: &str) -> io::Result<Vec<Vec<u8>>> {
        self.check_family(cf)?;
        self.db
            .iterator(IteratorMode::Start)
            .map(|row| {
                let (key, _) = row.map_err(io::Error::other)?;
                Ok(key.into_vec())
            })
            .collect()
    }

    fn write_batch(&mut self, ops: &[DbWriteBatchOp]) -> io::Result<()> {
        for op in ops {
            let cf = match op {
                DbWriteBatchOp::Put { cf, .. } | DbWriteBatchOp::Delete { cf, .. } => cf,
            };
            self.check_family(cf)?;
        }
        let mut batch = WriteBatch::default();
        for op in ops {
            match op {
                DbWriteBatchOp::Put { key, value, .. } => batch.put(key, value),
                DbWriteBatchOp::Delete { key, .. } => batch.delete(key),
            }
        }
        self.db.write(batch).map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Dir(std::path::PathBuf);

    impl Dir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("hl115-native-kv-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn native_batches_reopen_and_unknown_families_change_nothing() {
        let dir = Dir::new();
        let mut store = NativeShardKvStore::open(&dir.0, RocksDbShard::EvmState).unwrap();
        store
            .write_batch(&[
                DbWriteBatchOp::Put {
                    cf: "default".into(),
                    key: b"a".to_vec(),
                    value: b"one".to_vec(),
                },
                DbWriteBatchOp::Put {
                    cf: "default".into(),
                    key: b"b".to_vec(),
                    value: b"two".to_vec(),
                },
            ])
            .unwrap();
        let invalid = DbWriteBatchOp::Put {
            cf: "missing".into(),
            key: b"a".to_vec(),
            value: b"changed".to_vec(),
        };
        assert_eq!(
            store.write_batch(&[invalid]).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(store.get("default", b"a").unwrap(), Some(b"one".to_vec()));
        drop(store);

        assert!(dir.0.join("EvmState/CURRENT").is_file());
        assert!(!dir.0.join("EvmState/default.kv").exists());
        let mut store = NativeShardKvStore::open(&dir.0, RocksDbShard::EvmState).unwrap();
        assert_eq!(
            store.keys("default").unwrap(),
            [b"a".to_vec(), b"b".to_vec()]
        );
        store
            .write_batch(&[DbWriteBatchOp::Delete {
                cf: "default".into(),
                key: b"a".to_vec(),
            }])
            .unwrap();
        assert_eq!(store.get("default", b"a").unwrap(), None);
        assert_eq!(store.get("default", b"b").unwrap(), Some(b"two".to_vec()));
    }
}
