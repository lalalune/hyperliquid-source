//! Preserve the reference oracle update entry for static comparison.
use node115_alt_trading_action_deserialize::{
    unvalidated::Unvalidated,
    vote_global::{PerpCoin, UnvalidatedReferenceOracleConfigChange as Change},
};
use std::mem::{offset_of, size_of};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Entry = (Unvalidated<PerpCoin>, Change);

const _: () = {
    assert!(size_of::<Entry>() == 72);
    assert!(offset_of!(Entry, 0) == 0);
    assert!(offset_of!(Entry, 1.r) == 40);
};

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Entry> as unsafe fn(*mut Entry));
}
