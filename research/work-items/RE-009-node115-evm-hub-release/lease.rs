#![forbid(unsafe_code)]
use node115_rocksdb_checkpoint::{NativeHub, OwnedDatabase, OwnedHome};
use std::sync::Arc;

pub fn lease(root: &str) -> OwnedHome<true> {
    OwnedHome::new(root.to_owned())
}

pub fn open(owner: &OwnedHome<true>, cache: Option<usize>) -> OwnedDatabase {
    owner.open(node115_db::rocks_db::RocksDbShard::EvmState, cache)
}

pub fn release(hub: Arc<NativeHub>) {
    drop(hub)
}

pub fn close(db: Arc<OwnedDatabase>) {
    drop(db)
}
