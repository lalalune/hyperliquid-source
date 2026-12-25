use crate::db_home::{check_db_home, Shards};
use crate::rocks_db::{RocksDb, RocksDbShard};
use base::singleton_set::Singleton;
use std::collections::BTreeMap;
use std::sync::Arc;

pub struct OwnedDbDir {
    dir: String,
    _singleton: Singleton,
}

impl Drop for OwnedDbDir {
    fn drop(&mut self) {
        let _ = base::build_mode::arguments();
    }
}

impl OwnedDbDir {
    /// 0x16961b0
    pub fn new(dir: String) -> Arc<Self> {
        assert!(!dir.contains("checkpoint"), "OwnedDbDir invalid dir {dir}");
        let singleton = Singleton::new("OwnedDbDir", &dir);
        Arc::new(Self { dir, _singleton: singleton })
    }

    pub fn path(&self) -> &str {
        &self.dir
    }
}

/// A home together with the registered directory of every shard.
pub struct Owned<H> {
    pub home: H,
    pub dirs: BTreeMap<RocksDbShard, Arc<OwnedDbDir>>,
}

impl<H: Shards> Owned<H> {
    /// 0x57c4420 (core) and 0x57c42d0 (EvmState)
    pub fn new(home: H) -> Self {
        let dir = home.to_string();
        let dirs = H::shards().into_iter().map(|shard| (shard, OwnedDbDir::new(shard.dir_in(&dir)))).collect();
        Self { home, dirs }
    }

    /// 0x57c6530 (core) and 0x4524660 (EvmState)
    pub fn open(&self, shard: RocksDbShard, cache_gib: Option<usize>) -> RocksDb {

























        let owner =                 self.dirs[&shard].clone();
        check_db_home(&self.home);
        RocksDb::open_owned::<H>(owner, cache_gib)
    }
}
