#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(growth::INSERT);
    std::hint::black_box(growth::reserve_blocks as fn(&mut Vec<growth::Block>, usize));
    std::hint::black_box(growth::push_address as fn(&mut Vec<[u8; 20]>, [u8; 20]));
}
