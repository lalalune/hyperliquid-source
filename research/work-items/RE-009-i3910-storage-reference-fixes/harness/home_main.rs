#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "db/src/db_home.rs"]
mod db_home;

use db_home::{
    CoreHome, EvmHome, RocksDbShard, check_home, write_checkpoint_complete_marker,
};
use std::hint::black_box;

fn main() {
    let eh = black_box(EvmHome(String::from("x")));
    check_home(&eh);
    let ch1 = black_box(CoreHome::Default);
    let ch2 = black_box(CoreHome::Custom(String::from("y")));
    check_home(&ch1);
    check_home(&ch2);

    for s in [RocksDbShard::Exchange, RocksDbShard::Rpc, RocksDbShard::EvmState] {
        write_checkpoint_complete_marker(black_box(s), black_box("d"));
        let _ = black_box(format!("{s}"));
    }

    let p = black_box(String::from("p"));
    let _ = black_box(base::fu::touch(black_box(&p)));
    let _ = black_box(base::fu::touch(&p));
}

#[cfg(test)]
mod tests {
    use super::db_home::*;

    #[test]
    fn marker_names_and_bundle_guards_match_node115() {
        assert_eq!(
            checkpoint_complete_marker(RocksDbShard::EvmState, "/tmp/ck"),
            "/tmp/ck/CHECKPOINT_COMPLETE_EVMSTATE"
        );
        assert_eq!(
            checkpoint_complete_marker(RocksDbShard::Exchange, "/tmp/ck"),
            "/tmp/ck/CHECKPOINT_COMPLETE_EXCHANGE"
        );
        assert_eq!(
            checkpoint_complete_marker(RocksDbShard::Rpc, "/tmp/ck"),
            "/tmp/ck/CHECKPOINT_COMPLETE_RPC"
        );

        check_home(&EvmHome(String::from("/var/lib/clean_evm")));
        check_home(&CoreHome::Custom(String::from("/var/lib/clean_core")));

        let evm_panic = std::panic::catch_unwind(|| {
            check_home(&EvmHome(String::from("/data/EvmState/bad")));
        })
        .unwrap_err();
        assert_eq!(
            evm_panic.downcast_ref::<String>().unwrap(),
            "db_home contains db_bundle in path: EvmState"
        );

        let core_panic = std::panic::catch_unwind(|| {
            check_home(&CoreHome::Custom(String::from("/data/Exchange/bad")));
        })
        .unwrap_err();
        assert_eq!(
            core_panic.downcast_ref::<String>().unwrap(),
            "db_home contains db_bundle in path: Exchange"
        );

        let rpc_panic = std::panic::catch_unwind(|| {
            check_home(&CoreHome::Custom(String::from("/data/Rpc/bad")));
        })
        .unwrap_err();
        assert_eq!(
            rpc_panic.downcast_ref::<String>().unwrap(),
            "db_home contains db_bundle in path: Rpc"
        );
    }
}
