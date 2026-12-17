#![forbid(unsafe_code)]
use evm_hub_release::{close, lease, open, release};
use node115_db::rocks_db::RocksDbShard::EvmState;
use node115_rocksdb_checkpoint::{NativeHub, OwnedHome};
use std::{hint::black_box, panic::catch_unwind, sync::Arc};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Isolate the two ownership transitions with the same rendered home.
// Full path preparation is exercised on reopen in the library.
#[inline(never)]
fn build(owner: OwnedHome<true>, home: String, cache: Option<usize>) -> Arc<NativeHub> {
    let dbs = std::iter::once(EvmState)
        .map(|s| (s, Arc::new(open(&owner, cache))))
        .collect();
    Arc::new(NativeHub { home, dbs })
}

fn main() {
    let root = std::env::args().nth(1).unwrap();
    let hub = build(lease(&root), root.clone(), black_box(None));
    assert_eq!(hub.home, root);
    assert_eq!(hub.dbs.len(), 1);
    let db = hub.dbs[&EvmState].clone();
    let dir = db.owner().unwrap();
    assert_eq!(Arc::strong_count(dir), 1);
    assert_eq!(dir.path(), format!("{root}/EvmState"));
    let witness = Arc::downgrade(dir);
    let shared = hub.clone();
    db.put(b"evm", b"state").unwrap();
    release(hub);
    assert_eq!(Arc::strong_count(&db), 2);
    release(shared);
    assert_eq!(Arc::strong_count(&db), 1);
    assert_eq!(witness.strong_count(), 1);
    assert_eq!(db.get(b"evm").unwrap().unwrap(), b"state");
    assert!(catch_unwind(|| lease(&root)).is_err());
    close(db);
    assert!(witness.upgrade().is_none());
    let retry = lease(&root).into_hub(black_box(Some(0)));
    assert_eq!(retry.dbs[&EvmState].get(b"evm").unwrap().unwrap(), b"state");
    release(retry);
    drop(lease(&root));
    println!("Two hub releases, surviving handle, exclusive lease and zero-cache reopen passed");

    let invalid = format!("{root}/EvmState/bad");
    assert!(catch_unwind(|| build(lease(&invalid), invalid.clone(), None)).is_err());
    drop(lease(&invalid));
    assert!(!std::path::Path::new(&invalid).exists());
    println!("Rejected shard in home unwound and released the directory before native open");
}
