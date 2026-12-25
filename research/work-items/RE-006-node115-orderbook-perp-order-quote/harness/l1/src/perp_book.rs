//! Two-level perp book indexer (asset / 10_000 = dex, asset % 10_000 = book).
use crate::books::Book;
use crate::err::L1Err;
macro_rules! pb {
    ($n:ident, $x:ident) => {
        #[inline(never)]
        pub(crate) fn $n(asset: usize, ex: &crate::ex::$x) -> &Book {
            let pdi = asset / 10_000;
            let local = asset % 10_000;
            &ex.perp_dexes.get(pdi).ok_or(L1Err::UnknownPdi).unwrap().books[local]
        }
    };
}
pb!(book_l, L);
pb!(book_m, M);
