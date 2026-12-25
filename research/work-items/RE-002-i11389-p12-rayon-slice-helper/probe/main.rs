//! Independently authored reconstruction (MIT) for research/work-items/RE-002-i11389-p12-rayon-slice-helper:
//! rayon 1.10.0 bridge_producer_consumer::helper of node 115 0x29f8f40 and 0x29fb4b0 (423 bytes each).
//! A parallel for_each over a slice of 0x200-byte elements whose closure runs a nested parallel for_each over a
//! slice of 0x120-byte items held in each element; the inner closure captures the outer closure reference.
//! Item, Outer, Ctx and the inner closure body are stand-ins of the observed sizes; the closure body (node 115
//! 0x2425d20) and the outer helper (node 115 0x29f89a0) are not reproduced.
//! Build device: codegen-units = 2 (see the packet README for the sweep).
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod slice {
    use rayon::prelude::*;
    use std::hint::black_box;

    #[repr(C)]
    pub struct Item {
        pub w: [u64; 36],
    }

    pub struct Ctx {
        pub k: [u64; 8],
    }

    #[repr(C)]
    pub struct Outer {
        pub items: Vec<Item>,
        pub pad: [u64; 61],
    }

    pub fn slice_a(v: &[Outer], ctx: &Ctx) {
        v.par_iter().for_each(|o| o.items.par_iter().for_each(|e| {
        let mut acc: Vec<u64> = Vec::new();
        if black_box(e.w[0]) > black_box(ctx.k[0]) { black_box(&mut acc).push(e.w[0] ^ ctx.k[0]); }
        if black_box(e.w[1]) > black_box(ctx.k[1]) { black_box(&mut acc).push(e.w[1] ^ ctx.k[1]); }
        if black_box(e.w[2]) > black_box(ctx.k[2]) { black_box(&mut acc).push(e.w[2] ^ ctx.k[2]); }
        if black_box(e.w[3]) > black_box(ctx.k[3]) { black_box(&mut acc).push(e.w[3] ^ ctx.k[3]); }
        if black_box(e.w[4]) > black_box(ctx.k[4]) { black_box(&mut acc).push(e.w[4] ^ ctx.k[4]); }
        if black_box(e.w[5]) > black_box(ctx.k[5]) { black_box(&mut acc).push(e.w[5] ^ ctx.k[5]); }
        if black_box(e.w[6]) > black_box(ctx.k[6]) { black_box(&mut acc).push(e.w[6] ^ ctx.k[6]); }
        if black_box(e.w[7]) > black_box(ctx.k[7]) { black_box(&mut acc).push(e.w[7] ^ ctx.k[7]); }
        if black_box(e.w[8]) > black_box(ctx.k[0]) { black_box(&mut acc).push(e.w[8] ^ ctx.k[0]); }
        if black_box(e.w[9]) > black_box(ctx.k[1]) { black_box(&mut acc).push(e.w[9] ^ ctx.k[1]); }
        if black_box(e.w[10]) > black_box(ctx.k[2]) { black_box(&mut acc).push(e.w[10] ^ ctx.k[2]); }
        if black_box(e.w[11]) > black_box(ctx.k[3]) { black_box(&mut acc).push(e.w[11] ^ ctx.k[3]); }
        if black_box(e.w[12]) > black_box(ctx.k[4]) { black_box(&mut acc).push(e.w[12] ^ ctx.k[4]); }
        if black_box(e.w[13]) > black_box(ctx.k[5]) { black_box(&mut acc).push(e.w[13] ^ ctx.k[5]); }
        if black_box(e.w[14]) > black_box(ctx.k[6]) { black_box(&mut acc).push(e.w[14] ^ ctx.k[6]); }
        if black_box(e.w[15]) > black_box(ctx.k[7]) { black_box(&mut acc).push(e.w[15] ^ ctx.k[7]); }
        if black_box(e.w[16]) > black_box(ctx.k[0]) { black_box(&mut acc).push(e.w[16] ^ ctx.k[0]); }
        if black_box(e.w[17]) > black_box(ctx.k[1]) { black_box(&mut acc).push(e.w[17] ^ ctx.k[1]); }
        if black_box(e.w[18]) > black_box(ctx.k[2]) { black_box(&mut acc).push(e.w[18] ^ ctx.k[2]); }
        if black_box(e.w[19]) > black_box(ctx.k[3]) { black_box(&mut acc).push(e.w[19] ^ ctx.k[3]); }
        if black_box(e.w[20]) > black_box(ctx.k[4]) { black_box(&mut acc).push(e.w[20] ^ ctx.k[4]); }
        if black_box(e.w[21]) > black_box(ctx.k[5]) { black_box(&mut acc).push(e.w[21] ^ ctx.k[5]); }
        if black_box(e.w[22]) > black_box(ctx.k[6]) { black_box(&mut acc).push(e.w[22] ^ ctx.k[6]); }
        if black_box(e.w[23]) > black_box(ctx.k[7]) { black_box(&mut acc).push(e.w[23] ^ ctx.k[7]); }
        if black_box(e.w[24]) > black_box(ctx.k[0]) { black_box(&mut acc).push(e.w[24] ^ ctx.k[0]); }
        if black_box(e.w[25]) > black_box(ctx.k[1]) { black_box(&mut acc).push(e.w[25] ^ ctx.k[1]); }
        if black_box(e.w[26]) > black_box(ctx.k[2]) { black_box(&mut acc).push(e.w[26] ^ ctx.k[2]); }
        if black_box(e.w[27]) > black_box(ctx.k[3]) { black_box(&mut acc).push(e.w[27] ^ ctx.k[3]); }
        if black_box(e.w[28]) > black_box(ctx.k[4]) { black_box(&mut acc).push(e.w[28] ^ ctx.k[4]); }
        if black_box(e.w[29]) > black_box(ctx.k[5]) { black_box(&mut acc).push(e.w[29] ^ ctx.k[5]); }
        black_box(acc);
        }));
    }
}

use std::hint::black_box;
fn main() {
    let s: Option<(&[slice::Outer], &slice::Ctx)> = black_box(None);
    if let Some((s, c)) = s { slice::slice_a(s, c); }
}
