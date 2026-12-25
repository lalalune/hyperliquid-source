use crate::db_home::{DbHome, Shards};
use crate::owned_db_home::Owned;
use crate::rocks_db::{RocksDb, RocksDbShard};
use base::static_config::STATIC_CONFIG;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

pub struct DbHub<H> {
    pub home: H,
    pub dbs: BTreeMap<RocksDbShard, Arc<RocksDb>>,
}

/// 0x4e33ef0 (core) and 0x38b3ad0 (EvmState)
impl<H: Shards + Clone> DbHub<H> {
    pub fn new(input: Owned<H>, cache_gib: Option<usize>) -> Arc<Self> {
        let _ = base::build_mode::arguments();
        let path = input.home.to_string();






        base::fu::ensure_dirs(&path).unwrap();
        let open_one = |s| (s, Arc::new(input.open(s, cache_gib)));
        let dbs = H::shards().into_iter().map(open_one).collect();
        Arc::new(Self { home: input.home.clone(), dbs })
    }
}

type Properties<'a> = BTreeMap<RocksDbShard, BTreeMap<&'a str, Option<String>>>;

impl DbHub<DbHome> {
    /// 0x1692ca0; the three unwrap calls are at db/src/db_hub.rs:62:41, 66:14 and 68:14.
    pub(crate) fn checkpoint_shard(&self, dir: &str, shard: RocksDbShard) {
        let start = Instant::now();
























        base::fu::ensure_dir_exist(dir).unwrap();

        self.dbs
            .get(&shard)
            .unwrap()
            .create_checkpoint(&shard.dir_in(dir))
            .unwrap();
        let _ = base::build_mode::arguments();
        let _elapsed = start.elapsed();
        shard.mark_checkpoint_complete(dir);
    }

    fn properties<'a>(&self, names: &[&'a str; 3]) -> Properties<'a> {
        self.dbs
            .iter()
            .map(|(&shard, db)| (shard, names.iter().map(|&name| (name, db.property(name))).collect()))
            .collect()
    }

    /// 0x1692ff0
    pub fn checkpoint_evm(&self, height: u64) -> (String, bool) {
        let shard = RocksDbShard::EvmState;
        let dir = self.home.checkpoint_dir(height);
        let exists = shard.is_checkpoint_complete(&dir);
        if !exists {
            let _ = base::build_mode::arguments();
            #[cfg(not(feature = "neg_property_name"))]
            let names =
                ["rocksdb.cur-size-all-mem-tables", "rocksdb.block-cache-usage", "rocksdb.size-all-mem-tables"];
            #[cfg(feature = "neg_property_name")]
            let names =
                ["rocksdb.num-immutable-mem-table", "rocksdb.block-cache-usage", "rocksdb.size-all-mem-tables"];
            let _ = self.properties(&names);
            let dir = self.home.checkpoint_dir(height);
            self.checkpoint_shard(&dir, shard);
        }
        let created = !exists;
        (dir, created)
    }

    pub fn has_evm_checkpoint(&self, height: u64) -> bool {
        RocksDbShard::EvmState.is_checkpoint_complete(&self.home.checkpoint_dir(height))
    }
}

/// The home of the core shards; the default is below the configured directory.
#[derive(Clone)]
pub enum CoreHome {
    Default,
    Custom(String),
}

impl std::fmt::Display for CoreHome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Default => write!(f, "{}/hyperliquid_data/db_hub", STATIC_CONFIG.cham_dir),
            Self::Custom(home) => write!(f, "{home}"),
        }
    }
}

impl Shards for CoreHome {
    type List = [RocksDbShard; 2];
    const BLOCK: usize = 32 << 10;
    const CACHE_GIB: usize = 16;
    fn shards() -> Self::List {
        [RocksDbShard::Exchange, RocksDbShard::Rpc]
    }
}

pub fn check_core_home(home: &CoreHome) {
    crate::db_home::check_db_home(home);
}
