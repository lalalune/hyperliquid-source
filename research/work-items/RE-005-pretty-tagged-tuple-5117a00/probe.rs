use node115_alt_trading_action_serialize::Action;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn pretty(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn words(v: &mut Vec<u64>, n: usize) { v.reserve(n) }
fn main() {
    black_box(words as fn(&mut _, _));
    black_box(pretty as fn(&_) -> _);
}
