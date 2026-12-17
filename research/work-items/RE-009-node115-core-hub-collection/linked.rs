#![forbid(unsafe_code)]

use core_hub_collection::{copy_handles, open_core};
use node115_db::rocks_db::RocksDbShard::{Exchange, Rpc};
use node115_rocksdb_checkpoint as native;
use std::{hint::black_box, sync::Arc};

#[path = "../RE-009-node115-native-hub-fold/probe.rs"]
mod probe;

fn main() {
    probe::exercise();
    let root = format!("{}/reopen", std::env::args().nth(1).unwrap());
    let core = native::OwnedHome::<false>::new(root.clone());
    let hub = open_core(core, black_box(None));
    let copy = copy_handles(&hub);
    assert!(copy.keys().copied().eq([Exchange, Rpc]));
    for (s, db) in &copy {
        assert!(Arc::ptr_eq(&hub.dbs[s], db));
        db.put(b"key", [*s as u8]).unwrap();
    }
    drop(hub);
    for (s, db) in copy {
        assert_eq!(Arc::strong_count(&db), 1);
        assert_eq!(db.get(b"key").unwrap().unwrap(), [s as u8]);
    }
    let hub = open_core(native::OwnedHome::<false>::new(root), None);
    for (&s, db) in &hub.dbs {
        assert_eq!(db.get(b"key").unwrap().unwrap(), [s as u8]);
    }
    println!(
        "Exchange and Rpc copied handles survived hub release and both keys persisted across reopen."
    );
}
