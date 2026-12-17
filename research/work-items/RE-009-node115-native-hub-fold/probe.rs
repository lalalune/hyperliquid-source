use crate::native::{NativeHub, OwnedDatabase, OwnedHome};
use node115_db::{
    owned_db_home::OwnedDbDir,
    rocks_db::RocksDbShard::{self, EvmState, Exchange, Rpc},
};
use std::{fs, hint::black_box, panic::catch_unwind, path::Path, sync::Arc};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn run<const EVM: bool>(root: &str, shards: &[RocksDbShard]) {
    let owner = OwnedHome::<EVM>::new(root.to_owned());
    let hub = owner.into_hub(black_box(None));
    assert_eq!(hub.home, root);
    assert!(hub.dbs.keys().copied().eq(shards.iter().copied()));
    for &shard in shards {
        let db = &hub.dbs[&shard];
        let lease = db.owner().unwrap();
        assert_eq!(lease.path(), format!("{root}/{shard}"));
        assert_eq!(Arc::strong_count(lease), 1);
        db.put(b"key", [shard as u8]).unwrap();
    }
    let survivor = hub.dbs[&shards[0]].clone();
    let weak = Arc::downgrade(survivor.owner().unwrap());
    drop(hub);
    assert_eq!(weak.strong_count(), 1);
    assert_eq!(survivor.get(b"key").unwrap().unwrap(), [shards[0] as u8]);
    if !EVM {
        drop(OwnedDbDir::new(format!("{root}/Rpc")));
    }
    assert!(catch_unwind(|| OwnedHome::<EVM>::new(root.to_owned())).is_err());
    drop(survivor);
    assert_eq!(weak.strong_count(), 0);
    let reopened = OwnedHome::<EVM>::new(root.to_owned()).into_hub(black_box(Some(0)));
    for &shard in shards {
        assert_eq!(
            reopened.dbs[&shard].get(b"key").unwrap().unwrap(),
            [shard as u8]
        );
    }
    println!("{shards:?} retained one lease per handle, last release and zero-cache reopen passed");
}

fn interrupted(root: &str) {
    let path = Path::new(root);
    fs::create_dir(path).unwrap();
    let rpc = path.join("Rpc");
    fs::write(&rpc, b"file").unwrap();
    let input = OwnedHome::<false>::new(root.to_owned());
    assert!(catch_unwind(|| input.into_hub(None)).is_err());
    assert!(path.join("Exchange/CURRENT").is_file());
    assert_eq!(fs::read(&rpc).unwrap(), b"file");
    fs::remove_file(rpc).unwrap();
    let retry = OwnedHome::<false>::new(root.to_owned()).into_hub(None);
    assert_eq!(retry.dbs.len(), 2);
    let blocked = path.join("blocker");
    fs::write(&blocked, b"parent").unwrap();
    let owner = OwnedHome::<true>::new(format!("{root}/blocker/db"));
    assert!(catch_unwind(|| owner.into_hub(None)).is_err());
    assert_eq!(fs::read(&blocked).unwrap(), b"parent");
    drop(OwnedHome::<true>::new(format!("{root}/blocker/db")));
    println!(
        "Second open failed after Exchange creation. Both leases and the native lock were released. Parent failure released EVM."
    );
}

pub fn exercise() {
    let root = std::env::args().nth(1).unwrap();
    fs::create_dir(&root).unwrap();
    assert_eq!(size_of::<OwnedHome<true>>(), 48);
    assert_eq!(size_of::<NativeHub>(), 48);
    assert_eq!(size_of::<OwnedDatabase>(), 88);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    run::<true>(&format!("{root}/a/evm"), &[EvmState]);
    run::<false>(&format!("{root}/b/core"), &[Exchange, Rpc]);
    interrupted(&format!("{root}/partial"));
    std::panic::set_hook(hook);
}
