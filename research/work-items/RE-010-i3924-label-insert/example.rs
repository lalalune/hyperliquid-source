use support::H160;
pub fn keep() {
    std::hint::black_box(indexmap::map::VacantEntry::<H160, String>::insert as fn(_, _) -> _);
}
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn reserve(m: &mut indexmap::IndexMap<H160, String>, n: usize) -> bool {
    m.try_reserve(n).is_ok()
}
fn main() {
    keep();
    std::hint::black_box(touch as fn(_, _, _) -> _);
    std::hint::black_box(reserve as fn(_, _) -> _);
}

fn touch(m: &mut indexmap::IndexMap<H160, String>, k: H160, s: String) -> bool {
    m.entry(k).or_insert(s).is_empty()
}
