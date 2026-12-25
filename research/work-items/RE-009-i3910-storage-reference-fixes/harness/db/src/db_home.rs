#![forbid(unsafe_code)]
use core::fmt;
pub use base::static_config::CoreHome;
pub use shards::RocksDbShard;

pub struct EvmHome(pub String);

impl fmt::Display for EvmHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

pub trait HomeShards<const N: usize>: fmt::Display {
    const SHARDS: [RocksDbShard; N];
}

impl HomeShards<1> for EvmHome {
    const SHARDS: [RocksDbShard; 1] = [RocksDbShard::EvmState];
}

impl HomeShards<2> for CoreHome {
    const SHARDS: [RocksDbShard; 2] = [RocksDbShard::Exchange, RocksDbShard::Rpc];
}

#[inline(never)]
pub(crate) fn checkpoint_complete_marker(shard: RocksDbShard, dir: &str) -> String {
    let name = shard.to_string();
    let root = dir;
    format!("{root}/CHECKPOINT_COMPLETE_{}", name.to_uppercase())
}

#[inline(never)]
pub fn write_checkpoint_complete_marker(shard: RocksDbShard, dir: &str) {
    let p = checkpoint_complete_marker(shard, dir);
    #[cfg(not(feature = "neg_touch_loc"))]
    base::fu::touch_or_ignore(&p);
    #[cfg(feature = "neg_touch_loc")]
    { let _ = base::fu::touch(&p); }
}







































#[inline(never)]
pub fn check_home<const N: usize, H: HomeShards<N>>(home: &H) {
    let path = home.to_string();
    for shard in H::SHARDS { if path.contains(&shard.to_string()) {
            #[cfg(not(feature = "neg_bundle_msg"))]
            panic!("db_home contains db_bundle in path: {shard:?}");
            #[cfg(feature = "neg_bundle_msg")]
            panic!("db_home contains db_bundle {shard:?}");
    } }
}
