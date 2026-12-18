use node115_alt_trading_action_serialize::outcome::OutcomeDeployOperation;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(node115_alt_trading_action_serialize::outcome::root::<Bare> as fn());
    black_box(
        serde_json::ser::Compound::<&mut Vec<u8>, Bare>::ordinary::<u64>
            as fn(&mut _, &'static str, &_) -> _,
    );
    black_box(serde_json::ser::probe_extend::<Bare> as fn(&mut _, &_));
    black_box(words as fn(&mut _, _));
    black_box(operation as fn(&_, &mut _) -> _);
}
fn words(v: &mut Vec<u64>, size: usize) {
    v.reserve(size)
}
#[inline(never)]
fn operation(
    v: &OutcomeDeployOperation,
    s: &mut serde_json::Serializer<&mut Vec<u8>, Bare>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
struct Bare;
impl serde_json::ser::Formatter for Bare {}
