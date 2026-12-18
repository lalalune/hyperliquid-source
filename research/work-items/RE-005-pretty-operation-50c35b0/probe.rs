use node115_alt_trading_action_serialize::outcome::OutcomeDeployOperation;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(
        node115_alt_trading_action_serialize::outcome::open::<serde_json::ser::PrettyFormatter>
            as fn(&mut _, _, _) -> _,
    );
    black_box(words as fn(&mut _, _));
    black_box(operation as fn(&_, &mut _) -> _);
}
fn words(v: &mut Vec<u64>, size: usize) {
    v.reserve(size)
}
#[inline(never)]
fn operation(
    v: &OutcomeDeployOperation,
    s: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'_>>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
