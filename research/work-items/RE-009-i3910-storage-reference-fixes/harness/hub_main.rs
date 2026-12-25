#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "db/src/db_hub.rs"]
mod db_hub;

use db_hub::{DbHub, RocksDb, checkpoint_shard};
use shards::RocksDbShard;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

fn main() {
    let mut dbs = BTreeMap::new();
    dbs.insert(RocksDbShard::EvmState, Arc::new(RocksDb { inner: 1 }));
    let hub = black_box(DbHub { pad: [0; 3], dbs });
    let _ = black_box(hub.pad);
    checkpoint_shard(&hub, black_box("d"), black_box(RocksDbShard::EvmState));
    let p = black_box(String::from("p"));
    let _ = black_box(base::fu::touch(black_box(&p)));
    let _ = black_box(base::fu::touch(&p));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_shard_missing_panics() {
        let hub = DbHub { pad: [0; 3], dbs: BTreeMap::new() };
        let res = std::panic::catch_unwind(|| {
            checkpoint_shard(&hub, "/tmp", RocksDbShard::EvmState);
        });
        assert!(res.is_err());
    }
}
