mod l1_map;
type V = std::collections::BTreeSet<[u8; 20]>;
type M = l1_map::L1Map<u64, V>;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub fn take(m: &mut M) -> Option<(u64, V)> {
    m.pop_first()
}
