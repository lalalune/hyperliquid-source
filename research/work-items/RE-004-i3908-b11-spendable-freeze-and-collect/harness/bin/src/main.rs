#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    hl_i3908_b11_l1::anchor_all();
    std::hint::black_box(hl_i3908_b11_one::spots_aux as fn(&hl_i3908_b11_one::FastMap<usize>, u64, u64) -> usize);
}
