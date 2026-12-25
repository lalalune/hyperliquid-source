#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use jsonrpsee::core::server::MethodCallback;
use rustc_hash::FxHashMap;

fn main() {
    let f: fn(&mut FxHashMap<&'static str, MethodCallback>, &'static str, MethodCallback) -> Option<MethodCallback> =
        FxHashMap::<&'static str, MethodCallback>::insert;
    let f = std::hint::black_box(f);
    let mut m = FxHashMap::default();
    let r = f(&mut m, "a", std::hint::black_box(None::<MethodCallback>).unwrap());
    println!("{}", r.is_some());
}
