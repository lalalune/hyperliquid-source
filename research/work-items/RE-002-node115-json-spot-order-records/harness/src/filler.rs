//! Other users of `alloc::vec`: they make its generic methods a codegen unit of their own, apart from the writers.
//! In the node `Vec::<u8>::extend_from_slice` is a separate function and is still inlined into most writers.
use std::hint::black_box;
#[inline(never)]
fn row<const K: usize>(n: usize) {
    let mut v: Vec<[u64; K]> = Vec::new();
    v.resize(black_box(n), [n as u64; K]);
    v.retain(|r| r[0] > black_box(1));
    v.dedup_by_key(|r| r[0]);
    v.insert(black_box(n), [1; K]);
    v.extend_from_slice(black_box(&[[0; K]; 2]));
    v.extend_from_within(black_box(n)..);
    v.remove(black_box(n));
    v.swap_remove(black_box(n));
    let mut w = v.split_off(black_box(n));
    w.append(&mut v);
    black_box(w.drain(black_box(n)..).count());
    black_box(&w);
}
macro_rules! rows { ($n:ident $($k:literal)*) => { $( row::<$k>($n); )* } }
pub fn all(n: usize) {
    rows!(n 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
}
