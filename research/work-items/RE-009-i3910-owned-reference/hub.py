"""Use the real collector under a core hub constructor."""
from pathlib import Path
import sys
repo, out = map(Path, sys.argv[1:3])
out.mkdir(exist_ok=True, parents=True)
body = (repo/"src/node115-db/src/owned_db_home/core_directories.rs").read_text(encoding="utf-8").split('#[cfg(test)]')[0]
prefix, collector = body.split('pub fn acquire_core_directories')
prefix = prefix.replace('use crate::{owned_db_home::OwnedDbDir, rocks_db::RocksDbShard};',
                        'use db::OwnedDbDir;\nuse node115_db::rocks_db::RocksDbShard;')
prefix = prefix[:prefix.index("///")]
hub = """
pub struct DbHub { pub config: DbHubConfig, pub dbs: BTreeMap<RocksDbShard, Arc<OwnedDbDir>> }
#[inline(never)]
pub fn new_hub(config: DbHubConfig) -> DbHub {
    let root = config.to_string();
    let dbs = """
app = (repo/"research/work-items/RE-015-node115-db-hub-dir/harness/app/src/main.rs").read_text(encoding="utf-8")
old = (repo/"research/work-items/RE-015-node115-db-hub-dir/harness/hub/src/lib.rs").read_text(encoding="utf-8")
prefix += 'use std::fmt;\nuse global_constants::STATIC_CONFIG;\n'
prefix += old[old.index("pub struct DbHubConfig"):old.index("pub struct DbHub {")]
hub += collector.split('{\n',1)[1].rsplit('}',1)[0].strip()
hub += ";\n    DbHub { config, dbs }\n}\n"
if "bridge" in sys.argv[3:]:
    prefix += """#[inline(never)]
fn acquire(root: &str, shard: RocksDbShard) -> Arc<OwnedDbDir> {
    OwnedDbDir::new(format!("{root}/{shard}"))
}
"""
    hub = hub.replace('OwnedDbDir::new(format!("{root}/{shard}"))', 'acquire(&root, shard)')
if "single" in sys.argv[3:]:
    prefix += """#[inline(never)]
pub fn acquire_one(root: &str, shard: RocksDbShard) -> Arc<OwnedDbDir> {
    OwnedDbDir::new(format!("{root}/{shard}"))
}
"""
(out/"hub.rs").write_text('#![forbid(unsafe_code)]\n'+prefix+hub, encoding="utf-8")
(out/"app.rs").write_text(app, encoding="utf-8")
