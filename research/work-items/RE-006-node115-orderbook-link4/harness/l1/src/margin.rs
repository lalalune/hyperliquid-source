//! Placeholder for the out-of-line quote (`0x57cc7e0` / `0x57cd2c0`): call boundary only.
use crate::err::L1Err;
macro_rules! q {
    ($n:ident, $x:ident) => {
        #[inline(never)]
        pub(crate) fn $n(side: u32, asset: usize, px: u64, sz: u64, ex: &crate::ex::$x) -> Result<u64, L1Err> {
            if ex.depth == side as u64 { return Err(L1Err::Msg1(String::from("x"))); }
            if ex.depth == 77 { return Err(L1Err::UnknownPdi); }
            Ok(px.wrapping_mul(sz) ^ asset as u64)
        }
    };
}
q!(quote_m, M);
q!(quote_l, L);
q!(pquote_m, M);
q!(pquote_l, L);
