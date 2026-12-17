//! Instantiates the writers for MessagePack with field names.
//! The action payloads are compiled too: they are the other users of the shared writers.
use node115_alt_trading_action_serialize::Action;
use orderbook_twap_writers::twap::*;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn f<T: Serialize>(a: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec_named(a) }
fn main() {
    black_box(f::<Action> as fn(&_) -> _);
    black_box(f::<Vec<(u64, TwapState<Perp>)>> as fn(&_) -> _);
    black_box(f::<Vec<(u64, TwapState<Spot>)>> as fn(&_) -> _);
    black_box(f::<Vec<(u64, TwapOrder<Perp>)>> as fn(&_) -> _);
    black_box(f::<Vec<(u64, TwapOrder<Spot>)>> as fn(&_) -> _);
}
