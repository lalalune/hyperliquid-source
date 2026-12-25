//! `r_4fbd920` is compared. `r_4fbd410` is a control: RE-012-node115-profiled-reads-01 matched it with a forced inline
//! of the overlap helper, and it must still match without that.
use crate::{lock::*, model::*};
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
    r_4fbd920 w_4fbd920: Option<Loaded> => bool, |g| g.is_some();
    r_4fbd410 w_4fbd410: State => u64, |g| g.chain.count;
}

pub fn keep() {
    black_box((w_4fbd920 as *const (), w_4fbd410 as *const ()));
}
