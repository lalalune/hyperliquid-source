//! Native RocksDB implementation of the integrated `node115-db` KV interface.

use node115_db::rocks_db::{DbWriteBatchOp, RocksDbShard, ShardKvStore};
use rocksdb::{DB, IteratorMode, WriteBatch};
use std::{io, path::Path};

use crate::owned::options_for_shard;

/// A native shard using the same cache, block and write-buffer profiles as the
/// existing owned native open path. The caller owns exclusive directory access.
pub struct NativeShardKvStore {
    db: DB,
    shard: RocksDbShard,
}

impl NativeShardKvStore {
    pub fn open(db_home: &Path, shard: RocksDbShard) -> io::Result<Self> {
        shard.check_home(db_home)?;
        let options = options_for_shard(shard, None);
        let db = DB::open(&options, db_home.join(shard.dir_name())).map_err(io::Error::other)?;
        Ok(Self { db, shard })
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
