#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use base_crate::*;
use dbt::*;
use dbt::ma::*;
use dbt::mb::*;
use std::collections::BTreeMap;
use std::hint::black_box;

fn main() {
    let hub = black_box(DbHub { pad: [0; 3], dbs: BTreeMap::new() });
    let a = mk_a(black_box(DbKind::Candle), &hub);
    black_box(&a);
    let b = mk_b(black_box(DbKind::EvmTxs), &hub);
    black_box(&b);
    black_box(&mk_a2(black_box(DbKind::Candle), &hub));
    black_box(&mk_b2(black_box(DbKind::Candle), &hub));
    let _ = black_box(RocksDb { inner: 0 });
}
