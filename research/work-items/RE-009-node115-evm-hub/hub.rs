#![forbid(unsafe_code)]
use hub_handles::{Database, Hub};
use hub_ownership::{CoreHome, EvmHome, Owned, ensure_dirs, initialize_build_mode, open_directory};
use node115_db::rocks_db::{
    CORE_BLOCK_SIZE, CORE_DEFAULT_CACHE_BYTES, EVM_BLOCK_SIZE, EVM_DEFAULT_CACHE_BYTES,
    RocksDbShard::{self, EvmState, Exchange, Rpc},
    WRITE_BUFFER_BYTES,
};
use rocksdb::{BlockBasedOptions, Cache, DB, Options};
use std::{fmt, fs, hint::black_box, path::Path, sync::Arc};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

trait Shards<const N: usize>: Sized + Clone + fmt::Display {
    const SHARDS: [RocksDbShard; N];
    const BLOCK: u64;
    const DEFAULT: u64;
    fn share(hub: Hub<Self>) -> Arc<Hub<Self>>;
}

impl Shards<2> for CoreHome {
    const SHARDS: [RocksDbShard; 2] = [Exchange, Rpc];
    const BLOCK: u64 = CORE_BLOCK_SIZE;
    const DEFAULT: u64 = CORE_DEFAULT_CACHE_BYTES;
    fn share(hub: Hub<Self>) -> Arc<Hub<Self>> {
        hub_handles::shared(hub)
    }
}
impl Shards<1> for EvmHome {
    const SHARDS: [RocksDbShard; 1] = [EvmState];
    const BLOCK: u64 = EVM_BLOCK_SIZE;
    const DEFAULT: u64 = EVM_DEFAULT_CACHE_BYTES;
    fn share(hub: Hub<Self>) -> Arc<Hub<Self>> {
        Arc::new(hub)
    }
}

#[inline(never)]
fn open<H: Shards<N>, const N: usize>(
    input: &Owned<H>,
    shard: RocksDbShard,
    gib: Option<usize>,
) -> Database {
    let owner = input.dirs[&shard].clone();
    let path = format!("{}", input.home);
    for s in H::SHARDS {
        if path.contains(&s.to_string()) {
            panic!("db_home contains db_bundle in path: {s:?}");
        }
    }
    let mut blocks = BlockBasedOptions::default();
    let mib = gib
        .map(|n| n.saturating_mul(1024))
        .unwrap_or((H::DEFAULT >> 20) as usize);
    let cache = Cache::new_lru_cache(mib.saturating_mul(1 << 20));
    blocks.set_block_cache(&cache);
    blocks.set_block_size(H::BLOCK as usize);
    let mut options = Options::default();
    options.create_if_missing(true);
    options.set_write_buffer_size(WRITE_BUFFER_BYTES as usize);
    options.set_block_based_table_factory(&blocks);
    let db = DB::open(&options, owner.path()).unwrap();
    Database {
        db,
        owner: Some(owner),
    }
}

#[inline(never)]
fn build_hub<H: Shards<N>, const N: usize>(input: Owned<H>, cache: Option<usize>) -> Arc<Hub<H>> {
    initialize_build_mode();
    let path = input.home.to_string();
    ensure_dirs(&path).unwrap();
    let open_one = |s| (s, Arc::new(open(&input, s, cache)));
    let dbs = if N == 1 {
        std::iter::once(EvmState).map(open_one).collect()
    } else {
        H::SHARDS.into_iter().map(open_one).collect()
    };
    H::share(Hub {
        home: input.home.clone(),
        dbs,
    })
}

fn register<H: Shards<N>, const N: usize>(home: H) -> Owned<H> {
    let dirs = H::SHARDS
        .into_iter()
        .map(|s| (s, open_directory(format!("{home}/{s}"))))
        .collect();
    Owned { home, dirs }
}

fn exercise<H: Shards<N>, const N: usize>(home: H, cache: Option<usize>) {
    let path = format!("{home}");
    let hub = build_hub(register(home.clone()), cache);
    assert_eq!(format!("{}", hub.home), path);
    assert!(hub.dbs.keys().copied().eq(H::SHARDS));
    for s in H::SHARDS {
        let handle = &hub.dbs[&s];
        let dir = handle.owner.as_ref().unwrap();
        assert_eq!(dir.path(), format!("{path}/{s}"));
        assert_eq!(Arc::strong_count(dir), 1);
        handle.db.put(b"key", [s as u8]).unwrap();
    }
    let survivor = hub.dbs[&H::SHARDS[0]].clone();
    let weak = Arc::downgrade(survivor.owner.as_ref().unwrap());
    let copy: std::collections::BTreeMap<_, _> =
        hub.dbs.iter().map(|(s, db)| (*s, db.clone())).collect();
    for (s, db) in copy {
        assert!(Arc::ptr_eq(&db, &hub.dbs[&s]));
    }
    drop(hub);
    assert_eq!(weak.strong_count(), 1);
    assert_eq!(
        survivor.db.get(b"key").unwrap().unwrap(),
        [H::SHARDS[0] as u8]
    );
    for s in &H::SHARDS[1..] {
        drop(open_directory(format!("{path}/{s}")));
    }
    drop(survivor);
    assert_eq!(weak.strong_count(), 0);
    let retry = build_hub(register(home), black_box(Some(0)));
    for s in H::SHARDS {
        assert_eq!(retry.dbs[&s].db.get(b"key").unwrap().unwrap(), [s as u8]);
    }
    println!(
        "{:?} last handle and persisted keys verified after zero-cache reopen",
        H::SHARDS
    );
}

fn failures(root: &str) {
    let missing = CoreHome::Custom(format!("{root}/missing"));
    let mut input = register(missing);
    let weak = Arc::downgrade(&input.dirs[&Exchange]);
    drop(input.dirs.remove(&Rpc));
    assert!(std::panic::catch_unwind(|| build_hub(input, None)).is_err());
    assert!(weak.upgrade().is_none());

    let path = format!("{root}/interrupted");
    fs::create_dir(&path).unwrap();
    let rpc = Path::new(&path).join("Rpc");
    fs::write(&rpc, b"file").unwrap();
    let home = CoreHome::Custom(path.clone());
    let input = register(home.clone());
    assert!(std::panic::catch_unwind(|| build_hub(input, None)).is_err());
    assert!(Path::new(&path).join("Exchange/CURRENT").is_file());
    assert_eq!(fs::read(&rpc).unwrap(), b"file");
    fs::remove_file(rpc).unwrap();
    let retry = build_hub(register(home), None);
    assert_eq!(retry.dbs.len(), 2);
    let file = format!("{root}/parent");
    fs::write(&file, b"fixture").unwrap();
    let home = CoreHome::Custom(format!("{file}/db"));
    let blocked = register(home.clone());
    assert!(std::panic::catch_unwind(|| build_hub(blocked, None)).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"fixture");
    drop(register(home));
    println!("Missing shard, native second-open failure and parent failure released leases");
}

pub fn run() {
    let root = std::env::args().nth(1).unwrap();
    assert_eq!(std::env::var("HOME").unwrap(), root);
    assert_eq!(size_of::<Owned<CoreHome>>(), 48);
    assert_eq!(size_of::<Hub<CoreHome>>(), 48);
    assert_eq!(size_of::<Database>(), 88);
    std::panic::set_hook(Box::new(|_| {}));
    exercise(black_box(CoreHome::Default), black_box(None));
    exercise(
        black_box(CoreHome::Custom(format!("{root}/core"))),
        black_box(Some(1)),
    );
    exercise(black_box(EvmHome(format!("{root}/evm"))), black_box(None));
    failures(&root);
}
