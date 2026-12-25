#![forbid(unsafe_code)]
use base_crate::{dir_exists, rocksdb_checkpoint_destroy, RocksDbShard};
use std::collections::BTreeMap;
use std::fmt;
use std::hint::black_box;

use std::num::NonZeroUsize;

use std::sync::{Arc, LazyLock};
use std::time::Instant;

// Mirrors the observed LazyLock access footprint. Initializer unknown.
static LAZY_FLAG: LazyLock<[u64; 3]> = LazyLock::new(|| {
    if black_box(false) {
        panic!("lazy");
    }
    black_box([0u64; 3])
});

// ===== 1. storage: db/src/db_hub.rs DbHub::checkpoint_shard (0x1692ca0, 841 B) =====
pub struct RocksDb {
    pub inner: u64,
}

pub struct DbHub {
    pub pad: [u64; 3],
    pub dbs: BTreeMap<RocksDbShard, Arc<RocksDb>>,
}

#[inline(never)]
fn checkpoint_complete_marker(shard: RocksDbShard, dir: &str) -> String {
    format!(
        "{dir}/CHECKPOINT_COMPLETE_{}",
        shard.to_string().to_ascii_uppercase()
    )
}

#[inline(never)]
fn wrap_dir_err(dir: &&str, err: std::io::Error) -> anyhow::Error {
    black_box((dir, &err));
    if black_box(false) {
        panic!("direrr");
    }
    anyhow::Error::from(err)
}

#[inline(always)]
fn ensure_dir_exists(dir: &str) -> anyhow::Result<()> {
    if !dir_exists(dir) {
        std::fs::create_dir_all(dir).map_err(|e| wrap_dir_err(&dir, e))?;
    }
    Ok(())
}

#[inline(never)]
pub fn db_hub_checkpoint_shard(hub: &DbHub, dir: &str, shard: RocksDbShard) {
    let start = Instant::now();
    ensure_dir_exists(dir).unwrap();
    let db = &**hub.dbs.get(&shard).unwrap();
    {
        let s = shard;
        let d = dir;
        let path = format!("{d}/{s}");
        rocksdb_create_checkpoint(db, &path).unwrap();
    }
    let _ = *LAZY_FLAG;
    let _elapsed = start.elapsed();
    let marker = checkpoint_complete_marker(shard, dir);
    let _ = base_crate::publish_marker(&marker);
}

// ===== 2. storage: db/src/rocks_db.rs RocksDb::create_checkpoint (0x1698c00, 264 B) =====
pub struct RocksErr {
    pub msg: String,
}
impl fmt::Display for RocksErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}
impl fmt::Debug for RocksErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}
impl std::error::Error for RocksErr {}

pub struct CheckpointHandle(NonZeroUsize);
impl Drop for CheckpointHandle {
    #[inline(always)]
    fn drop(&mut self) {
        rocksdb_checkpoint_destroy(self.0);
    }
}

#[inline(never)]
fn checkpoint_new(db: &RocksDb) -> Result<CheckpointHandle, RocksErr> {
    black_box(db);
    if black_box(false) {
        panic!("cn");
    }
    if black_box(false) {
        return Err(RocksErr { msg: String::new() });
    }
    Ok(CheckpointHandle(NonZeroUsize::new(1).unwrap()))
}

#[inline(never)]
fn checkpoint_create(cp: &CheckpointHandle, dir: &str) -> Result<(), RocksErr> {
    black_box((cp, dir));
    if black_box(false) {
        panic!("cc");
    }
    if black_box(false) {
        return Err(RocksErr { msg: String::new() });
    }
    Ok(())
}

#[inline(never)]
fn remove_dir_tagged(dir: &&str, tag: &str, flag: bool) -> anyhow::Result<()> {
    black_box((dir, tag, flag));
    if black_box(false) {
        panic!("rmp");
    }
    if black_box(false) {
        return Err(anyhow::anyhow!("rm"));
    }
    Ok(())
}

#[inline(never)]
fn rocksdb_create_checkpoint(db: &RocksDb, dir: &str) -> anyhow::Result<()> {
    let cp = checkpoint_new(db)?;
    if dir_exists(dir) {
        let d = dir;
        let _ = remove_dir_tagged(&d, "remove_dir", false);
    }
    checkpoint_create(&cp, dir)?;
    Ok(())
}

#[inline(never)]
pub fn write_checkpoint_complete_marker(shard: RocksDbShard, dir: &str) {
    let p = checkpoint_complete_marker(shard, dir);
    let _ = base_crate::publish_marker(&p);
}

#[inline(never)]
pub fn retain_secondary(dir: &str, tag: &str, flag: bool) {
    let _ = black_box(remove_dir_tagged(&dir, tag, flag));
}
// Independent non-storage control. Compare both by-value and borrowed formatter paths.
pub struct ValidatorIp(pub std::net::Ipv4Addr);
impl fmt::Display for ValidatorIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}
#[inline(never)]
pub fn show_ip(ip: &ValidatorIp) -> String {
    format!("{ip}")
}
