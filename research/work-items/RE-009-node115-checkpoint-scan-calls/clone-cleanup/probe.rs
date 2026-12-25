use std::collections::BTreeSet;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<BTreeSet<String>> as unsafe fn(_));
    type Iter = std::collections::btree_set::IntoIter<String>;
    std::hint::black_box(Iter::next as fn(&mut Iter) -> Option<String>);
    std::hint::black_box(BTreeSet::<String>::clone as fn(&BTreeSet<String>) -> _);
}
