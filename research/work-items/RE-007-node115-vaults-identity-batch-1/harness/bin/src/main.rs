#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    hl_i3925_b1_l1::anchor_all();
    hl_i3925_b1_eq::anchor();
}
