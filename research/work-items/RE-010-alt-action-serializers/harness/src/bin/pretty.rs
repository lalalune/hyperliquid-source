//! Only indented JSON. Alone in its crate, one format merges into other units than beside the rest.
use node115_alt_trading_action_serialize::Action;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn f(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn main() {
    black_box(f as fn(&_) -> _);
}
