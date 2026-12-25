#![forbid(unsafe_code)]
use shards::RocksDbShard;
use std::collections::BTreeMap;
use std::fmt;
use std::hint::black_box;
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

static LAZY_FLAG: LazyLock<[u64; 3]> = LazyLock::new(|| {
    if black_box(false) { panic!("lazy"); }
    black_box([0u64; 3])
});

#[allow(dead_code)]
pub struct RocksDb { pub inner: u64 }
#[allow(dead_code)]
pub struct DbHub { pub pad: [u64; 3], pub dbs: BTreeMap<RocksDbShard, Arc<RocksDb>> }

#[inline(never)]
fn checkpoint_complete_marker(shard: RocksDbShard, dir: &str) -> String {
    let name = shard.to_string();
    let root = dir;
    format!("{root}/CHECKPOINT_COMPLETE_{}", name.to_uppercase())
}


































#[inline(never)]
pub fn checkpoint_shard(hub: &DbHub, dir: &str, shard: RocksDbShard) { let start = Instant::now();
    base::fu::ensure_dir_exists(dir)   .unwrap();
    let db = &**hub.dbs.get(&shard)

        //
            .unwrap();
    { let s = shard; let d = dir; let path = format!("{d}/{s}"); db.create_checkpoint(&path)
            .unwrap(); }
    let _ = *LAZY_FLAG;
    let _elapsed = start.elapsed();
    let marker = checkpoint_complete_marker(shard, dir);
    base::fu::touch_or_ignore(&marker);
}

pub struct RocksErr { pub msg: String }
impl fmt::Display for RocksErr { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.msg) } }
impl fmt::Debug for RocksErr { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.msg) } }
impl std::error::Error for RocksErr {}
#[inline(never)] pub extern "C" fn rocksdb_checkpoint_destroy(ptr: NonZeroUsize) { black_box(ptr); }
pub struct CheckpointHandle(NonZeroUsize);
impl Drop for CheckpointHandle { #[inline(always)] fn drop(&mut self) { rocksdb_checkpoint_destroy(self.0); } }
#[inline(never)] fn checkpoint_new(db: &RocksDb) -> Result<CheckpointHandle, RocksErr> { black_box(db); if black_box(false) { panic!("cn"); } if black_box(false) { return Err(RocksErr { msg: String::new() }); } Ok(CheckpointHandle(NonZeroUsize::new(1).unwrap())) }
#[inline(never)] fn checkpoint_create(cp: &CheckpointHandle, dir: &str) -> Result<(), RocksErr> { black_box((cp, dir)); if black_box(false) { panic!("cc"); } if black_box(false) { return Err(RocksErr { msg: String::new() }); } Ok(()) }
#[inline(never)] fn remove_dir_tagged(dir: &&str, tag: &str, flag: bool) -> anyhow::Result<()> { black_box((dir, tag, flag)); if black_box(false) { panic!("rmp"); } if black_box(false) { return Err(anyhow::anyhow!("rm")); } Ok(()) }
impl RocksDb { #[inline(never)] pub fn create_checkpoint(&self, dir: &str) -> anyhow::Result<()> { let cp = checkpoint_new(self)?; if base::fu::is_dir(dir) { let d = dir; let _ = remove_dir_tagged(&d, "remove_dir", false); } checkpoint_create(&cp, dir)?; Ok(()) } }
