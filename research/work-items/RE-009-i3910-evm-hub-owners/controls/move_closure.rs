// Control: as borrowed_helper, but the closure moves the &String (formatted through <&T as Display>).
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


#[allow(clippy::ptr_arg)]
fn dirs(root: &String) -> BTreeMap<RocksDbShard, Arc<OwnedDbDir>> {
    std::iter::once(RocksDbShard::EvmState)
        .map(move |shard| (shard, OwnedDbDir::new(format!("{root}/{shard}"))))
        .collect()
}

impl EvmDirectories {
    pub fn acquire(root: EvmHubRoot) -> Self {
        let dir = root.to_string();
        let dirs = dirs(&dir);
        Self { root, dirs }
    }
}
