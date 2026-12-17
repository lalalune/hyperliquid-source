#![forbid(unsafe_code)]

use base_stub::{
    BridgeReqKey, DepositVotes72, DepositVotes72Single, DropLeaf, EthEventId,
    InnerVal64SingleA, InnerVal64SingleB, L1Map,
};
use std::any::Any;
use std::collections::{btree_map, BTreeMap};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[inline(never)]
fn emit_drop_vtable<T: 'static>(x: T) {
    let b: Box<dyn Any> = Box::new(x);
    black_box(b);
}

#[inline(never)]
fn drop_dv(x: DepositVotes72) {
    drop(x);
}

#[inline(never)]
fn drop_opt_dv(x: Option<DepositVotes72>) {
    drop(x);
}

#[inline(never)]
fn drop_opt_dv_single(x: Option<DepositVotes72Single>) {
    drop(x);
}

#[inline(never)]
fn drop_opt_l1map_single(x: Option<L1Map<BridgeReqKey, InnerVal64SingleB>>) {
    drop(x);
}

#[inline(never)]
fn extra_drop_it_a(x: btree_map::IntoIter<BridgeReqKey, InnerVal64SingleA>) {
    drop(x);
}

#[inline(never)]
fn extra_drop_it_a2(x: btree_map::IntoIter<BridgeReqKey, InnerVal64SingleA>) {
    drop(x);
}

#[inline(never)]
fn extra_drop_it_b(x: btree_map::IntoIter<BridgeReqKey, InnerVal64SingleB>) {
    drop(x);
}

#[inline(never)]
fn extra_drop_it_b2(x: btree_map::IntoIter<BridgeReqKey, InnerVal64SingleB>) {
    drop(x);
}

fn main() {
    if let Some(v) = black_box(None::<DepositVotes72>) {
        drop_dv(v);
    }
    drop_opt_dv(black_box(None));
    drop_opt_dv_single(black_box(None));
    drop_opt_l1map_single(black_box(None));
    extra_drop_it_a(black_box(BTreeMap::new().into_iter()));
    extra_drop_it_a2(black_box(BTreeMap::new().into_iter()));
    extra_drop_it_b(black_box(BTreeMap::new().into_iter()));
    extra_drop_it_b2(black_box(BTreeMap::new().into_iter()));
    let it_u: btree_map::IntoIter<EthEventId, DropLeaf<72>> =
        black_box(BTreeMap::new().into_iter());
    emit_drop_vtable(it_u);
}
