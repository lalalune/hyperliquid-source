// Final crate of the finish_grow probe; linked with ThinLTO and never run. The allocator is the vendored
// tikv-jemallocator 0.6.0, so finish_grow calls _rjem_malloc/_rjem_realloc through the GOT as the node does.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
fn main() {
    let mut v: Vec<[u64; 8]> = Vec::new();
    let p = black_box(lib64::push64 as fn(&mut Vec<[u64; 8]>, [u64; 8]));
    p(&mut v, black_box([1; 8]));
    black_box(&v);
}
