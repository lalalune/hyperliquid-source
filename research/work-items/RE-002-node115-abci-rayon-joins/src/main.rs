//! One parallel for_each over a slice of 24-byte buckets, mapped to a pair of references.
use rayon::prelude::*;
use std::hint::black_box;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub struct Bucket {
    pub hash: u64,
    pub key: u64,
    pub value: usize,
}
pub struct Ctx {
    pub head: [u64; 17],
    pub rows: Vec<[u64; 34]>,
}

#[inline(never)]
pub fn each(ctx: &Ctx, v: &[Bucket]) {
    v.par_iter().map(|b| (&b.key, &b.value)).for_each(
        #[inline(never)]
        |(k, i)| {
            black_box((ctx.rows.get(*i), k, &ctx.head));
        },
    );
}

fn main() {
    let ctx = Ctx { head: [1; 17], rows: vec![[0; 34]; 4] };
    let v: Vec<Bucket> = (0..8).map(|i| Bucket { hash: i, key: i, value: i as usize }).collect();
    each(black_box(&ctx), black_box(&v));
}
