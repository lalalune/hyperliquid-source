// SPDX-License-Identifier: MIT
//! Callees in other parts of the node (stand-in bodies) and their types.
use crate::{margin_buy::*, qtys::Wei, spot_meta::SpotMeta};
use std::hint::black_box;

pub struct Balance {
    pub total: Wei,
    pub hold: Wei,
    pub other: u64,
}
impl Balance {
    #[inline]
    pub fn available(&self) -> Wei {
        self.total - self.hold
    }
}
pub struct UserSpot(u64);
impl UserSpot {
    /// 0x3c00800.
    #[inline(never)]
    pub fn balance(&self, token: u64) -> Balance {
        black_box((self, token));
        black_box(Balance { total: Wei(token), hold: Wei(self.0), other: token })
    }
}
pub struct SpotUsers(UserSpot);
impl SpotUsers {
    /// 0x3bf4c30.
    #[inline(never)]
    pub fn user_state(&self, user: &User) -> &UserSpot {
        black_box(user);
        black_box(&self.0)
    }
}
pub struct Loans(u64);
pub struct LoanBook(pub Loans);
impl LoanBook {
    /// 0x369a210.
    #[inline(never)]
    pub fn get(&self, user: &User) -> &Loans {
        black_box(user);
        black_box(&self.0)
    }
}
/// What 0x3693bd0 returns: a size limit, two prices and an amount.
pub struct Offer {
    pub limit: Option<u64>,
    pub px: u64,
    pub worst_px: u64,
    pub amount: Wei,
}
/// 0x3693bd0.
#[inline(never)]
pub fn offer(loans: &Loans, pair: u64, base: u64, quote: u64, reserves: &Reserves, meta: &SpotMeta) -> Result<Option<Offer>, Code> {
    black_box((loans, pair, base, quote, reserves, meta));
    black_box(Ok(None))
}
