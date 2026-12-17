#![forbid(unsafe_code)]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod base;
type Digest = [u8; 32];
type Vote = [u64; 8];
#[inline(never)]
fn collect(it: base::Iter<Digest, Vote>) -> Vec<Digest> {
    it.map(|(k, _)| k).copied().collect()
}
#[inline(never)]
fn step<'a>(
    it: &mut std::collections::btree_map::Iter<'a, Digest, Vote>,
) -> Option<(&'a Digest, &'a Vote)> {
    it.next()
}
#[inline(never)]
fn reserve(buf: &mut Vec<Digest>, n: usize) {
    buf.reserve(n)
}
fn main() {
    std::hint::black_box((
        collect as *const (),
        step as *const (),
        reserve as *const (),
    ));
}
