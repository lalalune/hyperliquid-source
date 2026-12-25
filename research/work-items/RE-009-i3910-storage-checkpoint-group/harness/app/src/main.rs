//! Callers that keep the functions out of line. Compiled only, never run.
use base::fu::*;
use db::{db_home::*, db_hub::{check_core_home, CoreHome, DbHub}, rocks_db::*};
use std::hint::black_box as b;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let p: String = std::env::args().next().unwrap();
    b(tmp_path(b(&p)));
    b(ensure_dirs(b(&p)).is_ok());
    b(is_file(&p));
    b(is_dir(&p));
    b(mv(b(&p), &p).is_ok());
    b(mv(&p, b(&p)).is_ok());
    b(write_bytes_to_file(b(&[1]), b(&p)).is_ok());
    b(write_bytes_to_file(b(&[2]), &p).is_ok());
    b(copy_dir_with_options(b(&p), &p, b(true)).is_ok());
    b(copy_dir_with_options(&p, b(&p), b(false)).is_ok());
    b(remove_dir(&p).is_ok());
    b(remove_dir(b(&p)).is_ok());
    b(base::shell::searches(b(&p), &p));
    drop(b(base::singleton_set::Singleton::new("a", b(&p))));
    b(base::singleton_set::Singleton::new as *const ());
    let hub = DbHub { home: DbHome(p.clone()), dbs: b(Default::default()) };
    b(hub.checkpoint_evm(b(1)));
    b(hub.checkpoint_evm(b(2)));
    let dir = b(db::owned_db_home::OwnedDbDir::new(b(p.clone())));
    b(dir.path());
    drop(dir);
    b(db::owned_db_home::OwnedDbDir::new as *const ());
    check_core_home(b(&CoreHome::Default));
    check_core_home(b(&CoreHome::Custom(p.clone())));
    check_evm_home(b(&DbHome(p.clone())));
    check_evm_home(b(&hub.home));
    b(hub.has_evm_checkpoint(b(3)));
    db::evm_db::checkpoint_to(&hub, b(&p));
    db::evm_db::checkpoint_to(&hub, &p);
    b(RocksDbShard::Rpc).mark_checkpoint_complete(&p);
    b(b(RocksDbShard::Exchange).is_checkpoint_complete(&p));
    b(evm_hub::hub as *const ());
    b(evm_db::restore_latest as *const ());
    b(evm_db::restore_row as *const ());
    b(evm_db::heights as *const ());
    b(evm_db::maintenance::prune as *const ());
    b(gossip_db::checkpoint as *const ());
    b(core_db::hub as *const ());
    b(others(&p).is_ok());
}
