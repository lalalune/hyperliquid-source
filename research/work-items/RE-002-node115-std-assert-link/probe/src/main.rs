use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let a = black_box(Some(1usize));
    assert_eq!(a, black_box(None));
    assert_eq!(black_box(1usize), black_box(2));
    assert_eq!(black_box(1u64), black_box(2));
}
