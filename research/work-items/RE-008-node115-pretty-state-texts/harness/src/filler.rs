//! Other users of `alloc::vec`. They make its generic methods a codegen unit of their own, apart from the
//! writers and the iterator adapters, as in the node: there `Vec::<u8>::extend_from_slice` is a separate
//! function and still inlined into most writers.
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
pub fn all(n: usize) { row::<1>(n); row::<2>(n); row::<3>(n); row::<4>(n); row::<5>(n); row::<6>(n); row::<7>(n); row::<8>(n); row::<9>(n);
    row::<10>(n); row::<11>(n); row::<12>(n); row::<13>(n); row::<14>(n); row::<15>(n); row::<16>(n); row::<17>(n); row::<18>(n);
    row::<19>(n); row::<20>(n); row::<21>(n); row::<22>(n); row::<23>(n); row::<24>(n); row::<25>(n); row::<26>(n); row::<27>(n);
    row::<28>(n); row::<29>(n); row::<30>(n); row::<31>(n); row::<32>(n); row::<33>(n); row::<34>(n); row::<35>(n); row::<36>(n);
    row::<37>(n); row::<38>(n); row::<39>(n); row::<40>(n); }
