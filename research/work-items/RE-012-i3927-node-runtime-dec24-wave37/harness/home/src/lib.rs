//! Users of the published `rocksdb` 0.21.0 crate in one library crate. `DB::open::<&String>` is the function under test.
//! The other items only shape its compilation unit; see the packet's README.
use rocksdb::{Error, Options, DB};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Keeps two instances of `DB::open`, which share one `open_raw`.
#[inline(never)]
pub fn users() {
    black_box(DB::open::<&String> as fn(_, _) -> _);
    black_box(DB::open::<&PathBuf> as fn(_, _) -> _);
}

// Exported, but called by nothing. The linker drops these two, and with them the other access modes of `open_raw`.
pub fn read_only(options: &Options, path: &Path) -> Result<DB, Error> {
    DB::open_for_read_only(options, path, false)
}
pub fn secondary(options: &Options, path: &Path) -> Result<DB, Error> {
    DB::open_as_secondary(options, path, path)
}

// Ordinary code of a storage crate. Its size decides which modules share a codegen unit.
pub fn insert(dirs: &mut BTreeMap<u8, Arc<String>>, shard: u8, dir: Arc<String>) -> Option<Arc<String>> {
    dirs.insert(shard, dir)
}
pub fn put(db: &DB, key: &[u8], value: &[u8]) {
    db.put(key, value).unwrap()
}
