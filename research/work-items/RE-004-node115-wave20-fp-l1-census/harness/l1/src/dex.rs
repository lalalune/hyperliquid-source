//! `l1/src/dex_registry` + `l1/src/books.rs` asset-routed book context helpers.
use std::hint::black_box;

use crate::err::L1Err;

#[repr(C)]
pub struct Book(pub [u64; 0x120 / 8]);

#[repr(C)]
pub struct PerpDex {
    pub books: Vec<Book>,
    _pad: [u8; 0x200 - 24],
}

pub use hl_w20_fpl1_ext::Clearinghouse;

#[repr(C)]
pub struct SpotState(pub [u64; 4]);

/// Exchange layout A: clearinghouses @0x7c0, perp dexes @0x1fa0, spot books @0x1fb8.
#[repr(C)]
pub struct ExA {
    _p0: [u8; 0x90],
    pub spot: SpotState,
    _p1: [u8; 0x7c0 - 0xb0],
    pub chs: Vec<Clearinghouse>,
    _p2: [u8; 0x1fa0 - 0x7d8],
    pub perp_dexes: Vec<PerpDex>,
    pub spot_books: Vec<Book>,
}

/// Exchange layout B: clearinghouses @0x1330, perp dexes @0x4630, spot books @0x4648.
#[repr(C)]
pub struct ExB {
    _p0: [u8; 0x90],
    pub spot: SpotState,
    _p1: [u8; 0x1330 - 0xb0],
    pub chs: Vec<Clearinghouse>,
    _p2: [u8; 0x4630 - 0x1348],
    pub perp_dexes: Vec<PerpDex>,
    pub spot_books: Vec<Book>,
}

pub enum Asset {
    Perp(usize),
    Spot(usize),
}

pub struct Ctx(pub [u64; 12]);

use crate::dexh::{spot_ctx, perp_ctx};

macro_rules! ex_impl {
    ($t:ident, $book_idx:ident, $ctx:ident) => {
        impl $t {
            #[inline(never)]
            pub fn $ctx(&self, asset: Asset) -> Ctx {
                match asset {
                    Asset::Spot(i) => spot_ctx(&self.spot_books[i], &self.spot),
                    Asset::Perp(a) => {
                        let book = crate::dexh::$book_idx(a, self);
                        let ch = self.chs.get(a / 10_000).ok_or(L1Err::UnknownPdi).unwrap();
                        perp_ctx(book, ch)
                    }
                }
            }
        }
    };
}

ex_impl!(ExA, book_idx_t276e1a0, ctx_t2c6ecb0);
ex_impl!(ExB, book_idx_t276e0d0, ctx_t2c6edc0);

#[inline(never)]
pub fn anchor() {
    black_box(ExA::ctx_t2c6ecb0 as fn(&ExA, Asset) -> Ctx);
    black_box(ExB::ctx_t2c6edc0 as fn(&ExB, Asset) -> Ctx);
}

impl ExB {
    #[inline(never)]
    pub fn ch_user_t2a88a20(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = hl_w20_fpl1_ext::ch_get(&self.chs, pdi);
        let v = ch.f58;
        crate::dexh::ch_user_helper(self, user, v, v == 0, pdi)
    }
    #[inline(never)]
    pub fn ch_user_t2a88a20_b(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = hl_w20_fpl1_ext::ch_get(&self.chs, pdi);
        match ch.f58 {
            0 => crate::dexh::ch_user_helper(self, user, 0, true, pdi),
            v => crate::dexh::ch_user_helper(self, user, v, false, pdi),
        }
    }
}

impl ExB {
    #[inline(never)]
    pub fn ch_user_t2a88a20_c(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = hl_w20_fpl1_ext::ch_get(&self.chs, pdi);
        let arg = match ch.f58 {
            0 => (0, true),
            v => (v, false),
        };
        crate::dexh::ch_user_helper2(self, user, arg, pdi)
    }
    #[inline(never)]
    pub fn ch_user_t2a88a20_d(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = hl_w20_fpl1_ext::ch_get(&self.chs, pdi);
        let (a, b) = if ch.f58 != 0 { (ch.f58, false) } else { (0, true) };
        crate::dexh::ch_user_helper(self, user, a, b, pdi)
    }
    #[inline(never)]
    pub fn ch_user_t2a88a20_e(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = hl_w20_fpl1_ext::ch_get(&self.chs, pdi);
        let o = std::num::NonZeroUsize::new(ch.f58);
        crate::dexh::ch_user_helper(self, user, o.map_or(0, |x| x.get()), o.is_none(), pdi)
    }
}

impl ExB {
    #[inline(never)]
    pub fn ch_user_t2a88a20_f(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = hl_w20_fpl1_ext::ch_get(&self.chs, pdi);
        if ch.f58 != 0 {
            crate::dexh::ch_user_helper(self, user, ch.f58, false, pdi)
        } else {
            crate::dexh::ch_user_helper(self, user, 0, true, pdi)
        }
    }
    #[inline(never)]
    pub fn ch_user_t2a88a20_g(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = hl_w20_fpl1_ext::ch_get(&self.chs, pdi);
        match std::num::NonZeroUsize::new(ch.f58) {
            Some(v) => crate::dexh::ch_user_helper(self, user, v.get(), false, pdi),
            None => crate::dexh::ch_user_helper(self, user, 0, true, pdi),
        }
    }
}

impl ExB {
    #[inline(never)]
    pub fn ch_user_t2a88a20_h(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = crate::dexh::ch_get_l1(&self.chs, pdi);
        match ch.f58 {
            0 => crate::dexh::ch_user_helper(self, user, 0, true, pdi),
            v => crate::dexh::ch_user_helper(self, user, v, false, pdi),
        }
    }
    #[inline(never)]
    pub fn ch_user_t2a88a20_i(&self, user: usize, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let ch = crate::dexh::ch_get_l1(&self.chs, pdi);
        let v = ch.f58;
        crate::dexh::ch_user_helper(self, user, v, v == 0, pdi)
    }
}

#[inline(never)]
pub fn anchor2() {
    black_box(ExB::ch_user_t2a88a20_h as fn(&ExB, usize, usize) -> u64);
    black_box(ExB::ch_user_t2a88a20_i as fn(&ExB, usize, usize) -> u64);
    black_box(ExB::ch_user_t2a88a20_f as fn(&ExB, usize, usize) -> u64);
    black_box(ExB::ch_user_t2a88a20_g as fn(&ExB, usize, usize) -> u64);
    black_box(ExB::ch_user_t2a88a20_c as fn(&ExB, usize, usize) -> u64);
    black_box(ExB::ch_user_t2a88a20_d as fn(&ExB, usize, usize) -> u64);
    black_box(ExB::ch_user_t2a88a20_e as fn(&ExB, usize, usize) -> u64);
    black_box(ExB::ch_user_t2a88a20 as fn(&ExB, usize, usize) -> u64);
    black_box(ExB::ch_user_t2a88a20_b as fn(&ExB, usize, usize) -> u64);
}

/// Sum of per-user NTL with alerting addition (closure body = 0x29dfea0).
#[inline(never)]
pub fn total_user_ntl_t29dfea0(ex: &ExA) -> crate::qtys::Ntl {
    let mut f = |acc: crate::qtys::Ntl, u: &crate::dexh::Address| acc + ex.user_ntl(*u);
    crate::dexh::drive_fold(&mut f)
}

#[inline(never)]
/// Variant where the closure reaches the exchange through a captured `&&Exchange`.
#[inline(never)]
pub fn total_user_ntl_t29dfea0_b(ex: &ExA) -> crate::qtys::Ntl {
    let exr = &ex;
    let mut f = move |acc: crate::qtys::Ntl, u: &crate::dexh::Address| acc + exr.user_ntl(*u);
    crate::dexh::drive_fold(&mut f)
}

#[inline(never)]
pub fn total_user_ntl_t29dfea0_c(ex: &ExA) -> crate::qtys::Ntl {
    let exr = &ex;
    let mut f = move |acc: crate::qtys::Ntl, u: &crate::dexh::Address| {
        let a = *u;
        acc + exr.user_ntl(a)
    };
    crate::dexh::drive_fold(&mut f)
}

#[inline(never)]
pub fn anchor3() {
    black_box(total_user_ntl_t29dfea0_c as fn(&ExA) -> crate::qtys::Ntl);
    black_box(total_user_ntl_t29dfea0_b as fn(&ExA) -> crate::qtys::Ntl);
    black_box(total_user_ntl_t29dfea0 as fn(&ExA) -> crate::qtys::Ntl);
}
