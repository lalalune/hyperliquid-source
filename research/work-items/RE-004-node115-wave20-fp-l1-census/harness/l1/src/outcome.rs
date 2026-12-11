//! `l1/src/exchange/impl_outcome.rs` user-outcome bookkeeping.
use std::collections::BTreeSet;
use std::hint::black_box;

use crate::err::L1Err;

#[repr(C)]
pub struct ExO1 {
    pub head: [u8; 0x2a8],
    pub dirty: bool,
    pub pad: [u8; 0xb78 - 0x2a9],
    pub flagged: BTreeSet<[u8; 20]>,
}

#[repr(C)]
pub struct ExO2 {
    pub head: [u8; 0x2a8],
    pub dirty: bool,
    pub pad: [u8; 0x16e8 - 0x2a9],
    pub flagged: BTreeSet<[u8; 20]>,
}

macro_rules! outcome_impl {
    ($t:ident, $name:ident) => {
        impl $t {
            /// impl_outcome.rs:355 — mark dirty, alert, remember the (non-zero) user, reject.
            #[inline(never)]
            pub(crate) fn $name(&mut self, user: Option<[u8; 20]>, kind: u8) -> Result<(), L1Err> {
                if kind == 0x25 {
                    return Ok(());
                }
                self.dirty = true;
                hl_w20_fpl1_ext::qty_alert(4);
                if let Some(u) = user {
                    if !u.iter().all(|b| *b == 0) {
                        self.flagged.insert(u);
                    }
                }
                Err(L1Err::Rejected)
            }
        }
    };
}
outcome_impl!(ExO1, reject_user_t555d0a0);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct H160(pub [u8; 20]);
impl H160 {
    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0u8)
    }
}

impl ExO1 {
    #[inline(never)]
    pub(crate) fn reject_user_t555d0a0_e(&mut self, user: Option<H160>, kind: u8) -> Result<(), L1Err> {
        if kind == 0x25 {
            return Ok(());
        }
        self.dirty = true;
        hl_w20_fpl1_ext::qty_alert(4);
        if user.is_some_and(|u| !u.is_zero()) {
            self.flagged.insert(user.unwrap().0);
        }
        Err(L1Err::Rejected)
    }
    #[inline(never)]
    pub(crate) fn reject_user_t555d0a0_f(&mut self, user: Option<H160>, kind: u8) -> Result<(), L1Err> {
        if kind == 0x25 {
            return Ok(());
        }
        self.dirty = true;
        hl_w20_fpl1_ext::qty_alert(4);
        if let Some(u) = user.filter(|u| !u.is_zero()) {
            self.flagged.insert(u.0);
        }
        Err(L1Err::Rejected)
    }
    #[inline(never)]
    pub(crate) fn reject_user_t555d0a0_g(&mut self, user: Option<H160>, kind: u8) -> Result<(), L1Err> {
        if kind == 0x25 {
            return Ok(());
        }
        self.dirty = true;
        hl_w20_fpl1_ext::qty_alert(4);
        if let Some(u) = user {
            if !u.is_zero() {
                self.flagged.insert(user.unwrap().0);
            }
        }
        Err(L1Err::Rejected)
    }
    #[inline(never)]
    pub(crate) fn reject_user_t555d0a0_b(&mut self, user: &Option<[u8; 20]>, kind: u8) -> Result<(), L1Err> {
        if kind == 0x25 {
            return Ok(());
        }
        self.dirty = true;
        hl_w20_fpl1_ext::qty_alert(4);
        if let Some(u) = user {
            if !u.iter().all(|b| *b == 0) {
                self.flagged.insert(*u);
            }
        }
        Err(L1Err::Rejected)
    }
    #[inline(never)]
    pub(crate) fn reject_user_t555d0a0_c(&mut self, user: Option<H160>, kind: u8) -> Result<(), L1Err> {
        if kind == 0x25 {
            return Ok(());
        }
        self.dirty = true;
        hl_w20_fpl1_ext::qty_alert(4);
        if let Some(u) = user {
            if !u.is_zero() {
                self.flagged.insert(u.0);
            }
        }
        Err(L1Err::Rejected)
    }
    #[inline(never)]
    pub(crate) fn reject_user_t555d0a0_d(&mut self, user: Option<H160>, kind: u8) -> Result<(), L1Err> {
        if kind != 0x25 {
            self.dirty = true;
            hl_w20_fpl1_ext::qty_alert(4);
            match user {
                Some(u) if !u.is_zero() => {
                    self.flagged.insert(u.0);
                }
                _ => {}
            }
            return Err(L1Err::Rejected);
        }
        Ok(())
    }
}
outcome_impl!(ExO2, reject_user_t555d150);

/// Other insertion sites into user sets (keeps `BTreeSet<Address>::insert` out of line).
#[inline(never)]
pub fn insert_users(s: &mut BTreeSet<[u8; 20]>, a: [u8; 20], b: [u8; 20]) -> bool {
    let x = s.insert(a);
    black_box(0);
    x & s.insert(b)
}

#[inline(never)]
pub fn insert_users2(s: &mut BTreeSet<[u8; 20]>, a: &[[u8; 20]]) {
    for u in a {
        s.insert(*u);
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(ExO1::reject_user_t555d0a0_b as fn(&mut ExO1, &Option<[u8; 20]>, u8) -> Result<(), L1Err>);
    black_box(ExO1::reject_user_t555d0a0_c as fn(&mut ExO1, Option<H160>, u8) -> Result<(), L1Err>);
    black_box(ExO1::reject_user_t555d0a0_d as fn(&mut ExO1, Option<H160>, u8) -> Result<(), L1Err>);
    black_box(ExO1::reject_user_t555d0a0_e as fn(&mut ExO1, Option<H160>, u8) -> Result<(), L1Err>);
    black_box(ExO1::reject_user_t555d0a0_f as fn(&mut ExO1, Option<H160>, u8) -> Result<(), L1Err>);
    black_box(ExO1::reject_user_t555d0a0_g as fn(&mut ExO1, Option<H160>, u8) -> Result<(), L1Err>);
    black_box(insert_users as fn(&mut BTreeSet<[u8; 20]>, [u8; 20], [u8; 20]) -> bool);
    black_box(insert_users2 as fn(&mut BTreeSet<[u8; 20]>, &[[u8; 20]]));
    black_box(ExO1::reject_user_t555d0a0 as fn(&mut ExO1, Option<[u8; 20]>, u8) -> Result<(), L1Err>);
    black_box(ExO2::reject_user_t555d150 as fn(&mut ExO2, Option<[u8; 20]>, u8) -> Result<(), L1Err>);
}
