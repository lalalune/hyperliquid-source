#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use base_crate::RocksDbShard;
use checkpoint::*;
use std::collections::BTreeMap;
use std::hint::black_box;

fn main() {
    let hub = black_box(DbHub {
        pad: [0; 3],
        dbs: BTreeMap::new(),
    });
    db_hub_checkpoint_shard(&hub, black_box("d"), black_box(RocksDbShard::Exchange));
    db_hub_checkpoint_shard(&hub, black_box("e"), black_box(RocksDbShard::Rpc));

    let _ = black_box(
        <ValidatorIp as std::fmt::Display>::fmt
            as fn(&ValidatorIp, &mut std::fmt::Formatter) -> std::fmt::Result,
    );
    retain_secondary("d", black_box("tag"), black_box(true));
    black_box(show_ip(&ValidatorIp(std::net::Ipv4Addr::LOCALHOST)));

    write_checkpoint_complete_marker(black_box(RocksDbShard::EvmState), black_box("d"));
}
