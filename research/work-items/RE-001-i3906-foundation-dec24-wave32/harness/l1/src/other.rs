//! Other users of the same helpers. They decide which unit each helper lands in. Build device.
use crate::{clearinghouse::*, dex_registry::clearinghouses::Clearinghouses, ticks::*, triggered::*};

#[inline(never)]
pub fn other(b: &mut Book, d: &mut Clearinghouses, k: u64) -> u64 {
    let x = b.sides.best()[0].map_or(0, |x| x.get());
    let c: &mut Clearinghouse = &mut d.rows[1];
    for (_, o) in b.users.iter_mut() {
        o.y[0] += 1
    }
    for (_, o) in b.users.iter_mut() {
        o.y[1] += 1
    }
    x ^ perp_divisor(c, k, x).get()
}
#[inline(never)]
pub fn order<const N: usize>(rows: &mut [[u64; N]]) {
    rows.sort_by_key(|x| x[1])
}
