//! Compared bodies: `r_<address>`, or the closure that `read` hands to `scope` inside the function of that name.
use crate::{lock::*, model::*};
use std::{collections::BTreeMap, hint::black_box};

/// Monomorphized read called directly from both arms of one outer scope.
macro_rules! direct {
    ($($name:ident $wrap:ident: $s:ty => $t:ty, $f:expr;)*) => {$(
        #[inline(never)]
        fn $name(l: &Lock<$s>, site: Site) -> $t {
            l.compute_read($f, site)
        }
        #[inline(never)]
        pub fn $wrap(id: &Id, l: &Lock<$s>, site: &Site) -> $t {
            if !id.1 {
                return $name(l, *site);
            }
            let held = black_box(id.0);
            let r = $name(l, *site);
            black_box(held);
            r
        }
    )*};
}
direct! {
    r_4fbd410 w_4fbd410: State => u64, |g| g.chain.count;
    r_4fbde20 w_4fbde20: Clocked => (u64, f64), |g| (g.count, g.time);
    r_4fc1160 w_4fc1160: Clocked => u64, |g| g.last;
    r_2a42560 w_2a42560: [u64; 3] => u64, |g| g[2];
    r_4fc8bd0 w_4fc8bd0: Mapped => BTreeMap<u32, [u64; 2]>, |g| g.map.clone();
    r_4fc7f80 w_4fc7f80: [u64; 5] => Snapshot, cached;
}

#[inline(never)]
pub fn r_4fc8640(id: &Id, l: &Lock<State>, a: &u64, b: &u64, site: &Site) {
    read(id, l, move |g| home_gate(a, b, &g.chain), site)
}
#[inline(never)]
pub fn r_4fc7980(id: &Id, l: &Lock<Fourfold>, x: &Fourfold, site: &Site) -> bool {
    read(id, l, move |g| *g != *x, site)
}
#[inline(never)]
pub fn r_4fc5d70(id: &Id, l: &Lock<State>, a: &u64, site: &Site) {
    read(id, l, move |g| check(a, &g.chain), site)
}
#[inline(never)]
pub fn r_2a49610(id: &Id, l: &Lock<State>, all: bool, site: &Site) -> Tables {
    read(id, l, move |g| tables(&g.chain, all), site)
}

pub fn keep() {
    black_box((w_4fbd410 as *const (), w_4fbde20 as *const (), w_4fc1160 as *const ()));
    black_box((w_2a42560 as *const (), w_4fc8bd0 as *const (), w_4fc7f80 as *const ()));
    black_box((r_4fc8640 as *const (), r_4fc7980 as *const (), r_4fc5d70 as *const (), r_2a49610 as *const ()));
}
