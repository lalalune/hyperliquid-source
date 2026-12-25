// SPDX-License-Identifier: MIT
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    hl_cv_l1::anchor();
}
