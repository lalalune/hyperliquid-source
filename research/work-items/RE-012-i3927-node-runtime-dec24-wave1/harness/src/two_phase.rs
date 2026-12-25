//! 0x2ca8130 / 0x5a59110 (265 B): drop glue of an async fn future (state +0x1d, two suspend points). State
//! 3 holds two nested futures (states +0xf98 and +0xf92) that pass one value down. State 4 holds a future
//! (state +0x903) with two droppable parameters. Every leaf is an opaque stand-in.
use std::hint::black_box;
use crate::opaque::*;
async fn d1(x: Opq<40, 0x9d>, _b: [u64; 3], _k: u8, g: u32, h: u32) {
    drop(x);
    black_box((g, h));
    let l = opq::<41, 0xad>();
    may_panic();
    l.await;
}
async fn c1(x: Opq<40, 0x9d>) { d1(x, black_box([0; 3]), black_box(0), black_box(0), black_box(0)).await; }
async fn a4(a: Opq<45, 9>, b: Nq<44, 16>, _c: [u64; 0x20], _k: (bool, bool, bool)) {
    drop((a, b));
    let l = opq::<46, 0xdf>();
    may_panic();
    l.await;
}
pub async fn outer(k: [u64; 3], z: [u8; 3]) {
    black_box((k, z));
    {
        let w: [u64; 3] = black_box([0; 3]);
        c1(opq()).await;
        black_box(w);
    }
    let a = opq::<45, 9>();
    let b = nq::<44, 16>();
    may_panic();
    let v: u64 = black_box(0);
    a4(a, b, black_box([0; 0x20]), black_box((false, false, false))).await;
    black_box(v);
}
pub fn keep() -> usize { glue2(outer) }
