//! Spot order cancellation by order id, with its event batch.
use crate::books::Book;
use crate::err::L1Err;
use hl_re006_ob_ext::{Event2c8, Tail};

macro_rules! sc {
    ($m:ident, $n:ident, $x:ident, $c:ident, $k:ident) => {
        pub mod $m {
            use super::*;
            impl crate::ex::$x {
                /// `books.rs:19:47`: an empty event batch is live across the lookup.
                #[inline]
                pub(super) fn spot_book(&self, asset: usize) -> (&Book, &Self) {
                    let _pending: Vec<Event2c8> = Vec::new();
                    (self.spot.0.get(asset).unwrap(), self)
                }
            }
            #[inline(never)]
            fn $n(ex: &crate::ex::$x, asset: usize, user: &u64, oid: u64, f: bool) -> Result<(), L1Err> {
                let (book, ex) = ex.spot_book(asset);
                let mut pending = Vec::new();
                let r = crate::cancel::$c(book, oid, user, ex, &mut pending, f);
                pending.push(Event2c8::Tail(Tail::End2));
                crate::events::$k(pending, ex);
                match r {
                    None => Ok(()),
                    Some(x) => Err(L1Err::Reject { reason: x as u8, info: crate::events::describe(1, asset, &ex.meta) }),
                }
            }
            /// Direct caller: the target body is internal (no `sret` return copy).
            #[inline(never)]
            pub(crate) fn call(ex: &crate::ex::$x, asset: usize, user: &u64, oid: u64, f: bool) -> bool {
                $n(ex, asset, user, oid, f).is_ok()
            }
        }
    };
}
sc!(l, spot_cancel_t5573680, L, cancel_l, commit_l);
sc!(m, spot_cancel_t2c31ae0, M, cancel_m, commit_m);
sc!(m2, spot_cancel_t5573bb0, M2, cancel_m2, commit_m2);
