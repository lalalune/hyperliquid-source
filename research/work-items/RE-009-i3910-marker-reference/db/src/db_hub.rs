use crate::rocks_db::create_checkpoint;
use base::fu;
use node115_db::rocks_db::RocksDbShard;
use node115_rocksdb_checkpoint::{Databases, Properties};
use std::{sync::LazyLock, time::Instant};

#[path = "../../../../../src/node115-db/src/owned_db_home/build_mode.rs"]
mod build_mode;

// Preserve the observed inlined Once load; the initializer identity is open.
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));

pub use node115_db::db_home::CheckpointHome as Home;

pub struct DbHub {
    pub home: Home,
    pub dbs: Databases,
}

#[inline(never)]
pub fn checkpoint_dir(home: &Home, height: u64) -> String {
    format!("{}/{height}", home.base())
}

#[inline(never)]
pub fn checkpoint_shard(hub: &DbHub, dir: &str, shard: RocksDbShard) {
    let start = Instant::now();
    fu::ensure_directory(dir).unwrap();
    let db: &rocksdb::DB = &***hub.dbs.get(&shard).unwrap();
    {
        let s = shard;
        let d = dir;
        let path = format!("{d}/{s}");
        create_checkpoint(db, &path).unwrap();
    }
    let _ = &*BUILD_MODE;
    let _elapsed = start.elapsed();
    let p = marker(shard, dir);
    let _ = fu::publish_marker(&p);
}

#[inline(never)]
pub fn checkpoint_evm(hub: &DbHub, height: u64) -> (String, bool) {
    let dir = checkpoint_dir(&hub.home, height);
    let exists = fu::is_file(&marker(RocksDbShard::EvmState, &dir));
    if !exists {
        let _ = &*BUILD_MODE;
        let names = [
            "rocksdb.cur-size-all-mem-tables",
            "rocksdb.block-cache-usage",
            "rocksdb.size-all-mem-tables",
        ];
        let stats: Properties<'_> = hub
            .dbs
            .iter()
            .map(|(&shard, db)| {
                let values = names
                    .iter()
                    .map(|&name| (name, db.property_value(name).unwrap_or_default()))
                    .collect();
                (shard, values)
            })
            .collect();
        drop(stats);
        let dest = checkpoint_dir(&hub.home, height);
        checkpoint_shard(hub, &dest, RocksDbShard::EvmState);
    }
    let created = !exists;
    (dir, created)
}

// Same formatter as node115_db::rocks_db::RocksDbShard::checkpoint_marker.
#[inline(never)]
pub fn marker(shard: RocksDbShard, dir: &str) -> String {
    let name = shard.to_string();
    let root = dir;
    format!("{root}/CHECKPOINT_COMPLETE_{}", name.to_uppercase())
}

#[inline(never)]
pub fn write_marker(shard: RocksDbShard, dir: &str) {
    let p = marker(shard, dir);
    let _ = fu::publish_marker(&p);
}

// Diagnostic used only by the synthetic fixture.
#[inline(never)]
pub fn read_marker(path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !std::path::Path::new(path).is_file() {
        return Err(anyhow::anyhow!("read_marker {path}: not a file").into());
    }
    Ok(std::fs::read(path)?)
}
