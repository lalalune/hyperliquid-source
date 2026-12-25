use crate::db_hub::DbHub;
use crate::rocks_db::RocksDbShard;

/// The second caller of 0x1692ca0 (0x38c3111) also passes EvmState.
pub fn checkpoint_to(hub: &DbHub, dir: &str) {
    hub.checkpoint_shard(dir, RocksDbShard::EvmState);
}
