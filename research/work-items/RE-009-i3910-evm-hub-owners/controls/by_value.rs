// Control: the rendered root is moved into a by-value helper, which frees it before the hub stores its fields.
use node115_db::rocks_db::RocksDbShard;
use owner::OwnedDbDir;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

pub struct EvmHubRoot {
    pub root: String,
}

impl fmt::Display for EvmHubRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.root)
    }
}

pub struct EvmDirectories {
    pub root: EvmHubRoot,
    pub dirs: BTreeMap<RocksDbShard, Arc<OwnedDbDir>>,
}


fn dirs(root: String) -> BTreeMap<RocksDbShard, Arc<OwnedDbDir>> {
    std::iter::once(RocksDbShard::EvmState)
        .map(|shard| (shard, OwnedDbDir::new(format!("{root}/{shard}"))))
        .collect()
}

impl EvmDirectories {
    pub fn acquire(root: EvmHubRoot) -> Self {
        let dirs = dirs(root.to_string());
        Self { root, dirs }
    }
}
