use node115_db::db_home::DbHome;
use node115_rocksdb_checkpoint::{NativeHub, checkpoint_evm};
use std::path::Path;
#[inline(never)]
pub fn automatic(hub: &NativeHub, height: u64) -> String {
    let home = DbHome::new(Path::new(&hub.home)).unwrap();
    let snap = checkpoint_evm(&hub.dbs, &home, height, |_| {}).unwrap();
    snap.directory.into_os_string().into_string().unwrap()
}
