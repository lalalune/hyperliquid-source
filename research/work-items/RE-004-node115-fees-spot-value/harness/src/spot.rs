//! Total value of a user's spot balances, #115 `0x3bf4cb0`.
use indexmap::IndexMap;
use crate::state::{EMPTY, SpotUser};
use outside::{Meta, Prices};
use std::{ops::AddAssign, panic::Location};

pub type Address = [u8; 20];

/// Quote amount in millionths.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ntl(pub u64);

impl AddAssign for Ntl {
    #[inline]
    #[track_caller]
    fn add_assign(&mut self, other: Self) {
        self.0 = match self.0.checked_add(other.0) {
            Some(sum) => sum,
            None => {
                outside::overflow(0, Location::caller());
                self.0.saturating_add(other.0)
            }
        };
    }
}

impl std::iter::Sum for Ntl {
    fn sum<I: Iterator<Item = Self>>(values: I) -> Self {
        values.fold(Self(0), |mut sum, value| {
            sum += value;
            sum
        })
    }
}

#[repr(C)]
pub struct Spot {
    pub head: [u8; 0x10],
    pub meta: Meta,
    gap: [u64; 0x66],
    pub users: IndexMap<Address, SpotUser>,
}
const _: () = assert!(std::mem::offset_of!(Spot, users) == 0x370);

impl Spot {
    /// Value of one balance. Tokens other than the two settlement tokens and HYPE count for at most 10^16.
    pub fn capped_value(&self, token: usize, amount: u64, prices: &Prices) -> Ntl {
        if token == 0 {
            return Ntl(amount / 100);
        }
        let Some(price) = outside::token_price(&self.head, token, prices) else {
            return Ntl(0);
        };
        let value = outside::token_value(amount, token, price, false, &self.meta).unwrap_or(0);
        if token != 1 && self.meta.token(token).name != "HYPE" {
            Ntl(value.min(10_000_000_000_000_000))
        } else {
            Ntl(value)
        }
    }

    #[inline(never)]
    pub fn total_value(&self, user: &Address, prices: &Prices) -> Ntl {
        self.users.get(user).unwrap_or(&EMPTY).balances.iter().map(|(token, balance)| self.capped_value(*token, balance.total, prices)).sum()
    }
}
#[inline(never)]
pub fn held(spot: &Spot, user: &Address) -> u64 {
    spot.users.get(user).map_or(0, |user| user.held())
}
