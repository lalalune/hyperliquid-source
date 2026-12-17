#![forbid(unsafe_code)]
use node115_rocksdb_checkpoint::{Databases, NativeHub};

#[inline(never)]
pub fn copy_handles(hub: &NativeHub) -> Databases {
    hub.dbs.iter().map(|(s, db)| (*s, db.clone())).collect()
}

use node115_rocksdb_checkpoint::OwnedHome;
use std::sync::Arc;
pub fn open_core(home: OwnedHome<false>, gib: Option<usize>) -> Arc<NativeHub> {
    home.into_hub(gib)
}
