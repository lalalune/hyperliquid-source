#![forbid(unsafe_code)]
use core_open::{OwnedHome, capacity, reopen};
use hub_ownership::CoreHome;
use node115_db::rocks_db::RocksDbShard::{EvmState, Exchange, Rpc};
use rocksdb::Options;
use std::{fs, hint::black_box, path::Path, sync::Arc};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let root = std::env::args().nth(1).unwrap();
    assert_eq!(std::env::var("HOME").unwrap(), root);
    for gib in [
        None,
        Some(0),
        Some(1),
        Some((1 << 34) - 1),
        Some(1 << 34),
        Some((1 << 54) - 1),
        Some(1 << 54),
        Some(usize::MAX),
    ] {
        assert_eq!(
            capacity(black_box(gib)),
            ((gib.unwrap_or(16) as u128) << 30).min(usize::MAX as u128) as usize
        );
    }
    let root = Path::new(&root);
    let opts = Options::default();
    let dbroot = root.join("store").display().to_string();
    let home = OwnedHome::new(CoreHome::Custom(dbroot.clone()));
    std::panic::set_hook(Box::new(|_| {}));
    assert!(std::panic::catch_unwind(|| home.open(EvmState, Some(0))).is_err());
    for shard in [Exchange, Rpc] {
        let path = format!("{dbroot}/{shard}");
        let missing = reopen(&path, &opts).err().unwrap();
        assert!(missing.to_string().contains("does not exist"));
        let db = home.open(black_box(shard), black_box(Some(0)));
        let dir = db.owner.as_ref().unwrap();
        assert_eq!(dir.path(), path);
        assert_eq!(Arc::strong_count(dir), 2);
        db.db.put(b"k", [shard as u8]).unwrap();
        assert!(
            reopen(&path, &opts)
                .err()
                .unwrap()
                .to_string()
                .contains("lock")
        );
        assert!(std::panic::catch_unwind(|| home.open(shard, Some(0))).is_err());
        assert_eq!(Arc::strong_count(dir), 2);
        drop(db);
        let next = reopen(&path, &opts).unwrap();
        assert_eq!(next.get(b"k").unwrap().unwrap(), [shard as u8]);
        println!("{shard:?} missing, create, two lock failures, count and persisted value checked");
    }
    drop(home);
    let embedded = format!("{dbroot}/bad\0path");
    assert!(reopen(&embedded, &opts).is_err());
    let file = root.join("file");
    fs::write(&file, b"fixture").unwrap();
    assert!(reopen(&format!("{}/sub", file.display()), &opts).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"fixture");
    println!("Eight cache boundaries, missing shard, embedded NUL and blocked parent checked");
}
