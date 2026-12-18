//! Instantiate pretty JSON writers and preserve borrowed field arguments.
//! The action payloads are compiled too: they are the other users of the shared writers.
use node115_alt_trading_action_serialize::Action;
use orderbook_twap_writers::twap::*;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn f<T: Serialize>(a: &T) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec_pretty(a)
}
fn main() {
    type Map = serde_json::ser::Compound<
        'static,
        &'static mut Vec<u8>,
        serde_json::ser::PrettyFormatter<'static>,
    >;
    black_box(fields::number::<Map> as *const ());
    black_box(fields::execution::<Map> as *const ());
    black_box(fields::notional::<Map> as *const ());
    black_box(wide as fn(&mut Vec<u64>, usize));
    black_box(f::<Action> as fn(&_) -> _);
    black_box(
        write_state::<Spot, &mut Vec<u8>, serde_json::ser::PrettyFormatter> as fn(&_, &mut _) -> _,
    );
    black_box(f::<Vec<(u64, TwapOrder<Spot>)>> as fn(&_) -> _);
}
fn wide(v: &mut Vec<u64>, extra: usize) {
    v.reserve(extra);
}
