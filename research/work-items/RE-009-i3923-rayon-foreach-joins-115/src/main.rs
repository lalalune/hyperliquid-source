//! One parallel for_each over a slice of 288-byte stand-in items with a one-word consumer (the closure by reference).
use rayon::prelude::*;
use std::hint::black_box;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub struct Item(pub [u64; 36]);
pub struct Ctx {
    pub head: [u64; 17],
}

#[inline(never)]
pub fn each(ctx: &Ctx, v: &[Item]) {
    v.par_iter().for_each(
        #[inline(never)]
        |x| {
            black_box((x, &ctx.head));
        },
    );
}

fn main() {
    let ctx = Ctx { head: [1; 17] };
    let v: Vec<Item> = (0..8).map(|i| Item([i; 36])).collect();
    each(black_box(&ctx), black_box(&v));
}
