#![forbid(unsafe_code)]
use node115_db::{
    owned_db_home::OwnedDbDir,
    rocks_db::{EVM_BLOCK_SIZE, RocksDbShard, WRITE_BUFFER_BYTES},
};
use rocksdb::{BlockBasedOptions, DB, Options};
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
        let owner = self.dirs[&shard].clone();
        self.check();
        Self::open_owned(owner, gib)
    }

    #[inline(always)]
    fn open_owned(owner: Arc<OwnedDbDir>, gib: Option<usize>) -> OwnedDatabase {
        let mut blocks = BlockBasedOptions::default();
        let cache = evm_cache::cache(gib);
        blocks.set_block_cache(&cache);
        blocks.set_block_size(EVM_BLOCK_SIZE as usize);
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

// Negative control for the group selected by the EVM open.
#[inline(never)]
pub fn check_core(home: &OwnedHome) {
    let path = home.to_string();
    for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
        if path.contains(&shard.to_string()) {
            panic!("db_home contains db_bundle in path: {shard:?}");
        }
    }
}

/// Reopen a preexisting fixture without allowing RocksDB to create the directory.
#[inline(never)]
pub fn reopen(root: &str) -> Result<DB, Box<dyn std::error::Error>> {
    std::fs::metadata(root).map_err(errors::report)?;
    DB::open(&Options::default(), root).map_err(Into::into)
}

mod errors {
    #[inline(never)]
    pub fn report(e: std::io::Error) -> Box<dyn std::error::Error> {
        Box::new(e)
    }
}
