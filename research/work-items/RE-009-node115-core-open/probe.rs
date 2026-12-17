#![forbid(unsafe_code)]
use node115_db::{
    owned_db_home::OwnedDbDir,
    rocks_db::{CORE_BLOCK_SIZE, RocksDbShard, WRITE_BUFFER_BYTES},
};
use rocksdb::{BlockBasedOptions, DB, Options};
use std::{collections::BTreeMap, sync::Arc};

pub struct OwnedHome {
    home: hub_ownership::CoreHome,
    dirs: BTreeMap<RocksDbShard, Arc<OwnedDbDir>>,
}

pub struct OwnedDatabase {
    pub db: DB,
    pub owner: Option<Arc<OwnedDbDir>>,
}

impl OwnedHome {
    pub fn new(home: hub_ownership::CoreHome) -> Self {
        let mut dirs = BTreeMap::new();
        for s in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
            dirs.insert(s, OwnedDbDir::new(format!("{home}/{s}")));
        }
        Self { home, dirs }
    }
    #[inline(never)]
    fn check(&self) {
        let path = self.home.to_string();
        for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
            if path.contains(&shard.to_string()) {
                panic!("db_home contains db_bundle in path: {shard:?}");
            }
        }
    }

    #[inline(never)]
    pub fn open(&self, shard: RocksDbShard, gib: Option<usize>) -> OwnedDatabase {
        let owner = self.dirs[&shard].clone();
        self.check();
        Self::open_owned(owner, gib)
    }

    #[inline(always)]
    fn open_owned(owner: Arc<OwnedDbDir>, gib: Option<usize>) -> OwnedDatabase {
        let mut blocks = BlockBasedOptions::default();
        let cache = core_cache::cache(gib);
        blocks.set_block_cache(&cache);
        blocks.set_block_size(CORE_BLOCK_SIZE as usize);
        let mut options = Options::default();
        options.create_if_missing(true);
        options.set_write_buffer_size(WRITE_BUFFER_BYTES as usize);
        options.set_block_based_table_factory(&blocks);
        let db = DB::open(&options, owner.path()).unwrap();
        OwnedDatabase {
            db,
            owner: Some(owner),
        }
    }
}

#[inline(never)]
fn reopen(opts: &Options, path: &String) -> Result<DB, rocksdb::Error> {
    DB::open(opts, path)
}

use core_cache::capacity;
use hub_ownership::CoreHome;
use node115_db::rocks_db::RocksDbShard::{EvmState, Exchange, Rpc};
use std::{fs, hint::black_box, path::Path};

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
        let missing = reopen(&opts, &path).err().unwrap();
        assert!(missing.to_string().contains("does not exist"));
        let db = home.open(black_box(shard), black_box(Some(0)));
        let dir = db.owner.as_ref().unwrap();
        assert_eq!(dir.path(), path);
        assert_eq!(Arc::strong_count(dir), 2);
        db.db.put(b"k", [shard as u8]).unwrap();
        assert!(
            reopen(&opts, &path)
                .err()
                .unwrap()
                .to_string()
                .contains("lock")
        );
        assert!(std::panic::catch_unwind(|| home.open(shard, Some(0))).is_err());
        assert_eq!(Arc::strong_count(dir), 2);
        drop(db);
        let next = reopen(&opts, &path).unwrap();
        assert_eq!(next.get(b"k").unwrap().unwrap(), [shard as u8]);
        println!("{shard:?} missing, create, two lock failures, count and persisted value checked");
    }
    drop(home);
    let embedded = format!("{dbroot}/bad\0path");
    assert!(reopen(&opts, &embedded).is_err());
    let file = root.join("file");
    fs::write(&file, b"fixture").unwrap();
    assert!(reopen(&opts, &format!("{}/sub", file.display())).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"fixture");
    println!("Eight cache boundaries, missing shard, embedded NUL and blocked parent checked");
}
