//! The six shard routers 0x3d4c7c0 to 0x57c6110; the missing shard panics at 51:18. Names are inferred.
use base_liner::daily_liner::DailyLiner;
use db::{db_hub::DbHub, rocks_db::{RocksDb, RocksDbShard}};
use node115_db::db_hub::DbKind;
use std::{collections::BTreeMap, sync::Arc};

pub struct Table {
    pub prefix: Vec<u8>,
    pub db: Arc<RocksDb>,
    pub kind: DbKind,
}

/// Only the size of an entry shows in #115; the element types are stand-ins.
pub type Tree<const N: usize> = BTreeMap<[u32; 4], [u32; N]>;

pub struct Route<const N: usize> {
    pub pending: Option<Tree<N>>,
    pub table: Table,
    pub writer: Option<DailyLiner>,
}























/// Column 18 of line 51 is the bracket of this index: a getter of the hub.
pub trait ShardDb {
    fn shard_db(&self, shard: RocksDbShard) -> &Arc<RocksDb>;
}

impl<H> ShardDb for DbHub<H> {
    fn shard_db(&self, shard: RocksDbShard) -> &Arc<RocksDb> {
        &self.dbs[&shard]
    }
}
