//! 0x2ac24f0 / 0x2ca6090 (245 B): drop glue of an async fn future (state +0x8be, one suspend point). It
//! awaits the `join` future (+0x800) for each entry of a consumed BTreeMap (IntoIter at +0x7b8) and also
//! owns a BTreeMap (+0x7a0) and two values with their own glue (+0 and +0x720).
use std::hint::black_box;
use crate::opaque::*;
use std::collections::BTreeMap;
#[derive(Clone, Copy)]
pub enum Kind { A, B, C, D, E, F, G, H }
pub async fn outer(k: [u32; 5], z: Kind) {
    black_box((k, z as u8));
    let b = opq::<51, 0xf>();
    let a = opq::<50, 0xe4>();
    let w: u64 = black_box(0);
    let n: BTreeMap<u64, [u64; 2]> = black_box(BTreeMap::new());
    let m: BTreeMap<u32, [u64; 3]> = black_box(BTreeMap::new());
    for (x, _) in n {
        black_box(x);
        crate::join::outer(black_box(String::new()), 0).await;
    }
    black_box((&a, &b, &m, w));
}
pub fn keep() -> usize { glue2(outer) }
