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
        let dirs = [RocksDbShard::Exchange, RocksDbShard::Rpc]
            .into_iter()
            .map(|shard| (shard, OwnedDbDir::new(format!("{home}/{shard}"))))
            .collect();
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
        let cache = rocksdb::Cache::new_lru_cache(capacity(gib));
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
pub fn reopen(path: &String, opts: &Options) -> Result<DB, rocksdb::Error> {
    DB::open(opts, path)
}
/// The first overflow check is gated by the presence of an override.
/// Keep the intermediate MiB default distinct from the byte conversion.
#[inline(always)]
pub fn capacity(gib: Option<usize>) -> usize {
    let overflow = gib.is_some_and(|n| n >> 54 != 0);
    let mib = gib.map(|n| n << 10).unwrap_or(16384);
    let mib = if overflow {
        std::hint::cold_path();
        usize::MAX
    } else {
        mib
    };
    mib.saturating_mul(1 << 20)
}
