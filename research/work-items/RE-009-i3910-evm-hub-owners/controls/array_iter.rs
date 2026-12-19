// Control: a one-element array iterator instead of the option iterator.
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


impl EvmDirectories {
    pub fn acquire(root: EvmHubRoot) -> Self {
        let dir = root.to_string();
        let dirs = [RocksDbShard::EvmState]
            .into_iter()
            .map(|shard| (shard, OwnedDbDir::new(format!("{dir}/{shard}"))))
            .collect();
        Self { root, dirs }
    }
}
