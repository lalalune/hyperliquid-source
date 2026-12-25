//! Restore preparation of the EVM state, compiled with one unit.
use db::{db_home::DbHome, owned_db_home::Owned, rocks_db::RocksDbShard};

/// 0x38b3830: remove what an earlier restore left below the home.
pub fn remove_stale(input: Owned<DbHome>) -> Owned<DbHome> {
    let path = input.home.to_string();
    if base::fu::is_dir(&path) {
        let _ = base::build_mode::arguments();
        for shard in [RocksDbShard::EvmState] {
            let stale = format!("{path}/{shard}");
            if base::fu::is_dir(&stale) {
                let _ = base::fu::remove_dir(&stale);
            }
        }
    } else {
        let _ = base::build_mode::arguments();
    }
    input
}

