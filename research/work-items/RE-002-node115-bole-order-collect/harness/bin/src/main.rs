#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    hl_i3908_p02a_one::anchor_all();
    hl_i3908_p02a_l1::anchor_all();
}
