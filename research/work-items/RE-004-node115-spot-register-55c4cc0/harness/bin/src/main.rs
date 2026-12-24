// SPDX-License-Identifier: MIT
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let m: &mut hl_ev115_l1::St = std::hint::black_box(None).unwrap();
    let m2: &mut hl_ev115_l1::St2 = std::hint::black_box(None).unwrap();
    hl_ev115_l1::anchor(m, m2);
    let e: &mut hl_ev115_l1::spot_meta::Exch = std::hint::black_box(None).unwrap();
    hl_ev115_l1::spot_meta::anchor_ev(e);
    let ga: &mut hl_ev115_l1::genesis::ExA = std::hint::black_box(None).unwrap();
    let gb: &mut hl_ev115_l1::genesis::ExB = std::hint::black_box(None).unwrap();
    hl_ev115_l1::genesis::anchor_gen(ga, gb);
    let ra: &mut hl_ev115_l1::genesis::ExA = std::hint::black_box(None).unwrap();
    hl_ev115_l1::register::anchor_reg(ra);
}
