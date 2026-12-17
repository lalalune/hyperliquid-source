// SPDX-License-Identifier: MIT
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    hl_i3908_p02e_l1::run(std::hint::black_box(&[]));
}
