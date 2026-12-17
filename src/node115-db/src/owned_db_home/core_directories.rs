use crate::{owned_db_home::OwnedDbDir, rocks_db::RocksDbShard};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Acquire both core shard names under the rendered hub root (node #115,
/// 0x57c4420 → 0x5168300 → 0x5b80150). The slash is unconditional.
///
/// # Panics
/// A path contains "checkpoint" or is already held. If acquiring Rpc fails,
/// the in-progress collection releases Exchange during unwind.
pub fn acquire_core_directories(root: String) -> BTreeMap<RocksDbShard, Arc<OwnedDbDir>> {
    [RocksDbShard::Exchange, RocksDbShard::Rpc]
        .into_iter()
        .map(|shard| (shard, OwnedDbDir::new(format!("{root}/{shard}"))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::catch_unwind;

    #[test]
    fn core_names_preserve_separators_and_exclude_evm() {
        for root in ["", "fixtures/α/", "fixtures/../hub"] {
            let owners = acquire_core_directories(root.into());
            let paths: Vec<_> = owners.values().map(|dir| dir.path()).collect();
            assert_eq!(paths, [format!("{root}/Exchange"), format!("{root}/Rpc")]);
            assert!(!owners.contains_key(&RocksDbShard::EvmState));
            let rpc = Arc::clone(&owners[&RocksDbShard::Rpc]);
            drop(owners);
            assert!(catch_unwind(|| acquire_core_directories(root.into())).is_err());
            // The first registration was released even though the second panicked.
            drop(OwnedDbDir::new(format!("{root}/Exchange")));
            drop(rpc);
            drop(acquire_core_directories(root.into()));
        }
    }

    #[test]
    fn invalid_root_checks_the_rendered_name() {
        let error = catch_unwind(|| acquire_core_directories("fixtures/checkpoint".into()))
            .err()
            .expect("reserved root");
        assert_eq!(
            error.downcast_ref::<String>().unwrap(),
            "OwnedDbDir invalid dir fixtures/checkpoint/Exchange"
        );
    }
}
