use crate::{owned_db_home::OwnedDbDir, rocks_db::RocksDbShard};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

/// Root of the EVM shard hub. Node #115 0x57c42d0 renders it with
/// `ToString` through the one-argument template 0x43b857 (`{}`), passing a
/// `&&String` to `<&T as Display>::fmt` 0x1696d50. The original type name is
/// not recovered; only the owned 24-byte String layout is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvmHubRoot {
    pub root: String,
}

impl fmt::Display for EvmHubRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.root)
    }
}

/// The EVM hub input: the root (+0) and the single EvmState directory owner
/// (+0x18), returned through sret by 0x57c42d0 (48 bytes).
pub struct EvmDirectories {
    pub root: EvmHubRoot,
    pub dirs: BTreeMap<RocksDbShard, Arc<OwnedDbDir>>,
}

impl EvmDirectories {
    /// Acquire `{root}/EvmState` (node #115 0x57c42d0 → 0x5162610 → 0x5b722c0).
    /// The shard comes from a one-element iterator whose None niche is tag 3.
    /// The rendered root is a local String that the closure borrows, and it is
    /// freed only after both fields are stored.
    ///
    /// # Panics
    /// The rendered path contains "checkpoint" or is already held.
    pub fn acquire(root: EvmHubRoot) -> Self {
        let dir = root.to_string();
        let dirs = std::iter::once(RocksDbShard::EvmState)
            .map(|shard| (shard, OwnedDbDir::new(format!("{dir}/{shard}"))))
            .collect();
        Self { root, dirs }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::catch_unwind;

    fn root(s: &str) -> EvmHubRoot {
        EvmHubRoot { root: s.into() }
    }

    #[test]
    fn evm_hub_holds_only_the_evm_shard() {
        for base in ["", "evm-fixtures/β/", "evm-fixtures/../hub"] {
            let hub = EvmDirectories::acquire(root(base));
            assert_eq!(hub.root, root(base));
            assert_eq!(hub.dirs.keys().copied().collect::<Vec<_>>(), [RocksDbShard::EvmState]);
            assert_eq!(hub.dirs[&RocksDbShard::EvmState].path(), format!("{base}/EvmState"));
            let held = Arc::clone(&hub.dirs[&RocksDbShard::EvmState]);
            drop(hub);
            // The owner is still alive through the extra handle.
            assert!(catch_unwind(|| EvmDirectories::acquire(root(base))).is_err());
            drop(held);
            drop(EvmDirectories::acquire(root(base)));
        }
    }

    #[test]
    fn evm_root_checks_the_rendered_name() {
        let error = catch_unwind(|| EvmDirectories::acquire(root("evm-fixtures/checkpoint")))
            .err()
            .expect("reserved root");
        assert_eq!(
            error.downcast_ref::<String>().unwrap(),
            "OwnedDbDir invalid dir evm-fixtures/checkpoint/EvmState"
        );
    }
}
