#![forbid(unsafe_code)]
use hub_ownership::CoreHome;
use node115_db::{owned_db_home::OwnedDbDir, rocks_db::RocksDbShard};
use std::{collections::BTreeMap, sync::Arc};

pub struct Database {
    pub db: rocksdb::DB,
    pub owner: Option<Arc<OwnedDbDir>>,
}

pub struct Hub<H> {
    pub home: H,
    pub dbs: BTreeMap<RocksDbShard, Arc<Database>>,
}

pub fn shared(hub: Hub<CoreHome>) -> Arc<Hub<CoreHome>> {
    Arc::new(hub)
}
