//! The two compared readers. `w_*` keeps each caller in the same codegen unit, as in the target.
use crate::{l1_map::L1Map, lock::*, model::*};
use std::hint::black_box;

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
    r_4fbe360 w_4fbe360: Table => L1Map<Key, [u8; 4]>, |state| project(&state.map);
    r_4fbcb40 w_4fbcb40: Snapshot => Snapshot, |state| state.clone();
}

pub fn keep() {
    black_box((w_4fbe360 as *const (), w_4fbcb40 as *const ()));
}
