use crate::db_hub::CoreHome;
use crate::rocks_db::RocksDbShard;
use std::fmt;

pub struct DbHome(pub String);

impl fmt::Display for DbHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

impl DbHome {
    pub fn base(&self) -> String {
        format!("{self}/checkpoint")
    }

    /// 0x1692ab0
    pub(crate) fn checkpoint_dir(&self, height: u64) -> String {
        format!("{}/{height}", self.base())
    }
}
























































/// 0x5a007c0 (core shards) and 0x44699c0 (EvmState), panic at db/src/db_home.rs:85:13.
#[inline(never)]
fn check_db_home<H: Shards>(home: &H) {
    let dir = home.to_string();
    for shard in H::shards() {
        if dir.contains(&shard.to_string()) {
            panic!("db_home contains db_bundle in path: {shard:?}");
        }
    }
}

/// The shards that a home holds.
pub trait Shards: fmt::Display {
    type List: IntoIterator<Item = RocksDbShard>;
    fn shards() -> Self::List;
}

impl Shards for DbHome {
    type List = [RocksDbShard; 1];
    fn shards() -> Self::List {
        [RocksDbShard::EvmState]
    }
}

impl Shards for CoreHome {
    type List = [RocksDbShard; 2];
    fn shards() -> Self::List {
        [RocksDbShard::Exchange, RocksDbShard::Rpc]
    }
}

pub fn check_core_home(home: &CoreHome) {
    check_db_home(home);
}

pub fn check_evm_home(home: &DbHome) {
    check_db_home(home);
}
