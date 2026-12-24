//! 0x2abde10 (285 B): drop glue of an async fn future that awaits the `retry` future and then a future with two
//! suspend points of its own. Matches in the two-codegen-unit build only: sixteen units give the 280-byte form,
//! which is the registered twin 0x2ca1b80.
use std::hint::black_box;
use crate::opaque::*;
async fn inner(l: (std::alloc::Layout, u64), s: Option<String>, m: [u64; 5]) {
    black_box(s);
    black_box(l);
    black_box(m);
    opq::<71, 0x43a>().await;
    opq::<72, 0x20>().await;
}
pub async fn outer(a: Option<String>, x: [u64; 6], z: bool) {
    let mut b: Option<String> = a;
    black_box(x);
    black_box(z);
    let y: [u64; 2] = black_box([0; 2]);
    if black_box(false) { drop(b); }
    crate::retry::outer([0; 5]).await;
    if black_box(false) { b = None; }
    let c: Option<String> = black_box(None);
    if black_box(true) { inner(black_box((std::alloc::Layout::new::<u8>(), 0)), c, black_box([0; 5])).await; }
    black_box(&y);
    black_box(z);
}
pub fn keep() -> usize { glue3(outer) }
