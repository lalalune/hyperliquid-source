//! The registered directories of a home that has at most one shard. All names are inferred.
use db::{owned_db_home::OwnedDbDir, rocks_db::RocksDbShard};
use std::{collections::BTreeMap, sync::Arc};

type Dirs = BTreeMap<RocksDbShard, Arc<OwnedDbDir>>;

/// Keeps the parts of `option` that both share out of line; not itself in the comparison.
pub fn once(dir: &String, shard: RocksDbShard) -> Dirs {
    std::iter::once(shard).map(|shard| (shard, OwnedDbDir::new(shard.dir_in(dir)))).collect()
}

/// 0x23702c0 is the vector that 0x23b0180 (`BTreeMap::from_iter`) collects first.
pub fn option(dir: &String, shard: Option<RocksDbShard>) -> Dirs {
    #[cfg(not(feature = "neg_reference"))]
    return shard.into_iter().map(|shard| (shard, OwnedDbDir::new(format!("{}/{shard}", *dir)))).collect();
    #[cfg(feature = "neg_reference")]
    return shard.into_iter().map(|shard| (shard, OwnedDbDir::new(format!("{dir}/{shard}")))).collect();
}
