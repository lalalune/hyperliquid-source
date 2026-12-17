// SPDX-License-Identifier: MIT
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let m: &mut hl_nt115_l1::St = std::hint::black_box(None).unwrap();
    let m2: &mut hl_nt115_l1::St2 = std::hint::black_box(None).unwrap();
    hl_nt115_l1::anchor(m, m2);
}
