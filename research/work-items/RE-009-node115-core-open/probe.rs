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
pub fn reopen(opts: &Options, path: &String) -> Result<DB, rocksdb::Error> {
    DB::open(opts, path)
}

pub fn exercise(root: &std::path::Path, shard: RocksDbShard, gib: Option<usize>) {
    let h = OwnedHome::new(hub_ownership::CoreHome::Custom(
        root.to_str().unwrap().to_owned(),
    ));
    let db = h.open(shard, gib);
    let path = db.owner.as_ref().unwrap().path().to_owned();
    let w = Arc::downgrade(db.owner.as_ref().unwrap());
    assert_eq!(w.strong_count(), 2);
    drop(h);
    assert_eq!(w.strong_count(), 1);
    db.db.put("probe", b"value").unwrap();
    drop(db);
    assert!(w.upgrade().is_none());
    let reader = reopen(&Options::default(), &path).unwrap();
    assert_eq!(reader.get("probe").unwrap().unwrap(), b"value");
}

use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(exercise as fn(&std::path::Path, RocksDbShard, Option<usize>));
    black_box(reopen as fn(&rocksdb::Options, &String) -> Result<rocksdb::DB, rocksdb::Error>);
    black_box(OwnedHome::open as fn(&OwnedHome, RocksDbShard, Option<usize>) -> OwnedDatabase);
    black_box(OwnedHome::new as fn(hub_ownership::CoreHome) -> OwnedHome);
    let arg = std::env::args().nth(1).unwrap();
    let root = std::path::Path::new(&arg);
    for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
        exercise(root, black_box(shard), black_box(Some(0)));
    }
}
