//! Placeholder for the out-of-line book cancel (`0x23cdf70` / `0x58e0b40`): call boundary only.
use crate::books::Book;
use hl_re006_ob_ext::{Event2c8, UnwindDrop};
macro_rules! c {
    ($n:ident, $x:ident) => {
        #[inline(never)]
        pub(crate) fn $n(b: &Book, oid: u64, user: &u64, ex: &crate::ex::$x, ev: &mut Vec<Event2c8>, f: bool) -> Option<bool> {
            if ex.depth == oid { return None; }
            ev.push(Event2c8::A(UnwindDrop(*user)));
            std::hint::black_box(b.mark);
            Some(f)
        }
    };
}
c!(cancel_m, M);
c!(cancel_l, L);
c!(cancel_m2, M2);
