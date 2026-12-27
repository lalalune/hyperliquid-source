//! Keeps the reconstructed functions alive through ThinLTO. Never run against anything.
#![forbid(unsafe_code)]
use std::hint::black_box as b;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

fn main() {
    b(hl_re006_ob_book::own_scan::scan as fn(&_, &_, _, _, _, &mut _) -> _);
}
