//! Out-of-line book-context builders (bodies are placeholders; only the call boundary is modelled).
use std::hint::black_box;
use crate::dex::{Book, SpotState, Clearinghouse, Ctx, ExA, ExB};
use crate::err::L1Err;

#[inline(never)]
pub(crate) fn spot_ctx(book: &Book, spot: &SpotState) -> Ctx {
    black_box((book, spot));
    Ctx([black_box(0); 12])
}

#[inline(never)]
pub(crate) fn perp_ctx(book: &Book, ch: &Clearinghouse) -> Ctx {
    black_box((book, ch));
    Ctx([black_box(1); 12])
}


macro_rules! book_idx {
    ($t:ident, $name:ident) => {
        /// `Exchange::perp_book(asset)` (`asset / 10_000` = perp dex, `asset % 10_000` = local book).
        #[inline(never)]
        pub(crate) fn $name(asset: usize, ex: &$t) -> &Book {
            let pdi = asset / 10_000;
            let local = asset % 10_000;
            &ex.perp_dexes.get(pdi).ok_or(L1Err::UnknownPdi).unwrap().books[local]
        }
    };
}
book_idx!(ExA, book_idx_t276e1a0);
book_idx!(ExB, book_idx_t276e0d0);

#[inline(never)]
pub(crate) fn ch_user_helper(ex: &crate::dex::ExB, user: usize, v: usize, flag: bool, pdi: usize) -> u64 {
    black_box((ex as *const _ as usize, user, v, flag, pdi));
    black_box(7)
}

#[inline(never)]
pub(crate) fn ch_user_helper2(ex: &crate::dex::ExB, user: usize, arg: (usize, bool), pdi: usize) -> u64 {
    black_box((ex as *const _ as usize, user, arg, pdi));
    black_box(7)
}

/// 20-byte user address (H160).
#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);

impl ExA {
    /// `Exchange::user_ntl(user)` (0x2a8ae60; body not modelled).
    #[inline(never)]
    pub(crate) fn user_ntl(&self, user: Address) -> crate::qtys::Ntl {
        black_box(self as *const _ as usize);
        black_box(&user);
        crate::qtys::Ntl(black_box(3))
    }
}

#[inline(never)]
pub(crate) fn drive_fold(f: &mut dyn FnMut(crate::qtys::Ntl, &Address) -> crate::qtys::Ntl) -> crate::qtys::Ntl {
    let a = Address(black_box([0u8; 20]));
    f(crate::qtys::Ntl(0), &a)
}

/// Address-taken anchor: keeps the out-of-line helpers' signatures intact
/// (no interprocedural argument rewriting), mirroring node #115 where they
/// are cross-CGU hidden symbols.
#[inline(never)]
pub fn anchor_helpers() {
    black_box(spot_ctx as fn(&Book, &SpotState) -> Ctx);
    black_box(perp_ctx as fn(&Book, &Clearinghouse) -> Ctx);
    black_box(book_idx_t276e1a0 as fn(usize, &ExA) -> &Book);
    black_box(book_idx_t276e0d0 as fn(usize, &ExB) -> &Book);
    black_box(ch_user_helper as fn(&ExB, usize, usize, bool, usize) -> u64);
    black_box(ch_user_helper2 as fn(&ExB, usize, (usize, bool), usize) -> u64);
    black_box(ExA::user_ntl as fn(&ExA, Address) -> crate::qtys::Ntl);
    black_box(drive_fold as fn(&mut dyn FnMut(crate::qtys::Ntl, &Address) -> crate::qtys::Ntl) -> crate::qtys::Ntl);
}

/// `Clearinghouses::get(pdi)` (clearinghouses.rs:11), separate codegen unit.
pub fn ch_get_l1(chs: &[Clearinghouse], pdi: usize) -> &Clearinghouse {
    chs.get(pdi).ok_or(L1Err::UnknownPdi).unwrap()
}
