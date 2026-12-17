use assets_a_fold_l1::{pdi::Pdi, perp_amounts::AmountMeta};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let meta = AmountMeta::new(Pdi(0), Vec::new());
    black_box(black_box(&meta).named_amounts(black_box(&[])));
}
