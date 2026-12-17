#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let mut set: std::collections::BTreeSet<usize> = (0..4096).collect();
    let remove = std::hint::black_box(hl_w12_coll_lib::check_4c8 as fn(&mut _, &usize) -> bool);
    for key in 0..4096 {
        assert!(remove(&mut set, &key));
        assert!(!remove(&mut set, &key));
    }
    assert!(set.is_empty());
}
