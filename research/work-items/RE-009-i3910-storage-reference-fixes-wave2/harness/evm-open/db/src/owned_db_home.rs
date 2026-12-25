#![forbid(unsafe_code)]
use node115_db::{
    owned_db_home::OwnedDbDir,
    rocks_db::RocksDbShard,
};
use rocksdb::DB;
use std::{collections::BTreeMap, fmt, sync::Arc};

pub struct OwnedHome {
    home: String,
    dirs: BTreeMap<RocksDbShard, Arc<OwnedDbDir>>,
}

pub struct OwnedDatabase {
    pub db: DB,
    pub owner: Option<Arc<OwnedDbDir>>,
}

impl fmt::Display for OwnedHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.home)
    }
}

impl OwnedHome {
    pub fn new(home: String) -> Self {
        let shard = RocksDbShard::EvmState;
        let dir = OwnedDbDir::new(format!("{home}/{shard}"));
        Self {
            home,
            dirs: BTreeMap::from([(shard, dir)]),
        }
    }

    #[inline(never)]
    fn check(&self) {
        let path = self.to_string();
        for shard in [RocksDbShard::EvmState] {
            if path.contains(&shard.to_string()) {
                panic!("db_home contains db_bundle in path: {shard:?}");
            }
        }
    }

























    #[inline(never)]
    pub fn open(&self, shard: RocksDbShard, gib: Option<usize>) -> OwnedDatabase {
        #[cfg(not(ctl_bad_line))]
        let owner =        self.dirs[&shard].clone();
        #[cfg(ctl_bad_line)]
        let owner = self.dirs[&shard].clone();
        self.check();
        crate::rocks_db::open_owned(owner, gib)
    }
}

#[inline(never)]
pub fn check_core(home: &OwnedHome) {
    let path = home.to_string();
    for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
        if path.contains(&shard.to_string()) {
            panic!("db_home contains db_bundle in path: {shard:?}");
        }
    }
}
