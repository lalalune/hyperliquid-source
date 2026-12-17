#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let m = Box::leak(Box::new(hl_tm_l1::tm::Meta { tokens: Vec::new(), pad: [0; 7], dex: 0 }));
    hl_tm_l1::tm::anchor_tm(std::hint::black_box(m), std::hint::black_box(&[]));
}
