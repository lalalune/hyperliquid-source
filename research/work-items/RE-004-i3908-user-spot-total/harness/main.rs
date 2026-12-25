#![forbid(unsafe_code)]
//! Node #115 `0x3bf4cb0`: the total value of a user's spot balances. MIT.
use base::{Head, Prices};
use l1_map::L1Map;
use std::collections::{btree_map, VecDeque};
use std::hint::black_box;
use std::iter::Sum;
use std::ops::Add;
use std::panic::Location;
use std::sync::LazyLock;

mod l1_map;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

/// Upper bound for the value of one balance.
const CAP: u64 = 10_000_000_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Usd(u64);

impl Add for Usd {
    type Output = Self;
    /// Report an overflow and saturate.
    #[inline]
    fn add(self, other: Self) -> Self {
        match self.0.checked_add(other.0) {
            Some(sum) => Self(sum),
            None => {
                base::alert(0, Location::caller());
                Self(self.0.saturating_add(other.0))
            }
        }
    }
}

impl Sum for Usd {
    #[inline]
    fn sum<I: Iterator<Item = Self>>(values: I) -> Self {
        values.fold(Usd(0), |a, b| a + b)
    }
}

#[repr(C)]
pub struct Balance {
    amount: u64,
    rest: [u64; 2],
}

/// Balances of one user (0x50 B). Only the first map is read.
#[repr(C)]
pub struct Balances {
    tokens: L1Map<usize, Balance>,
    other: [u64; 6],
}

/// Shown for a user without balances.
static EMPTY: LazyLock<Balances> =
    LazyLock::new(|| Balances { tokens: L1Map::Small(VecDeque::new()), other: black_box([0; 6]) });

pub type User = [u8; 20];

pub struct Users(Vec<(User, Balances)>);

impl Users {
    /// Boundary for `0x4716cc0`.
    #[inline(never)]
    pub fn get(&self, user: &User) -> Option<&Balances> {
        black_box(self.0.iter().find(|row| row.0 == *user)).map(|row| &row.1)
    }
}

#[repr(C)]
pub struct Ledger {
    head: Head,
    gap: [u64; 102],
    users: Users,
}

#[inline]
fn balance_value(ledger: &Ledger, token: usize, amount: u64, prices: &Prices) -> Usd {
    if token == 0 {
        return Usd(amount / 100);
    }
    let Some(price) = base::price(&ledger.head, token, prices) else { return Usd(0) };
    let value = base::value(amount, token, price, false, &ledger.head.meta).unwrap_or(0);
    if token == 1 || spot_meta::token(&ledger.head.meta, token).name == "HYPE" {
        Usd(value)
    } else {
        Usd(value.min(CAP))
    }
}

/// Node `0x3bf4cb0..0x3bf4f9f`.
#[inline(never)]
pub fn total(ledger: &Ledger, user: &User, prices: &Prices) -> Usd {
    let balances = ledger.users.get(user).unwrap_or(&EMPTY);
    balances.tokens.iter().map(|(token, balance)| balance_value(ledger, *token, balance.amount, prices)).sum()
}

type Step = for<'a, 'b> fn(&'b mut btree_map::Iter<'a, usize, Balance>) -> Option<(&'a usize, &'a Balance)>;

fn main() {
    black_box(total as fn(&Ledger, &User, &Prices) -> Usd);
    // Taking the addresses keeps the pointer arguments of both boundaries.
    black_box(Users::get as for<'a> fn(&'a Users, &User) -> Option<&'a Balances>);
    black_box(l1_map::next_row as Step);
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::{Meta, Token};
    use std::mem::{offset_of, size_of};

    const ME: User = [7; 20];

    fn ledger(tokens: L1Map<usize, Balance>) -> Ledger {
        let token = |i: usize| Token {
            prefix: [0; 6],
            name: ["USDC", "PURR", "ABC", "HYPE", "HYPER"][i].to_string(),
            tail: [0; 0x110],
        };
        let meta = Meta { spots: vec![], tokens: (0..5).map(token).collect() };
        let users = Users(vec![([1; 20], Balances { tokens: rows(&[(0, 900)]), other: [0; 6] }), (ME, Balances { tokens, other: [0; 6] })]);
        Ledger { head: Head { words: [0; 2], meta }, gap: [0; 102], users }
    }
    fn balance(amount: u64) -> Balance {
        Balance { amount, rest: [0; 2] }
    }
    fn rows(list: &[(usize, u64)]) -> L1Map<usize, Balance> {
        L1Map::Small(list.iter().map(|&(token, amount)| (token, balance(amount))).collect())
    }
    fn prices(list: &[u64]) -> Prices {
        Prices(list.to_vec())
    }

    #[test]
    fn layout() {
        assert_eq!((size_of::<Balances>(), size_of::<(usize, Balance)>(), size_of::<Token>()), (0x50, 0x20, 0x158));
        assert_eq!((offset_of!(Ledger, users), offset_of!(Head, meta), offset_of!(Meta, tokens)), (0x370, 0x10, 0x18));
        assert_eq!(offset_of!(Token, name), 0x30);
    }
    #[test]
    fn ring_and_tree_agree() {
        let list = [(0, 1_099), (1, 3), (2, 5), (4, 7)];
        let tree = L1Map::Large(list.iter().map(|&(token, amount)| (token, balance(amount))).collect());
        for map in [rows(&list), tree] {
            assert_eq!(total(&ledger(map), &ME, &prices(&[0, 10, 100, 0, 1_000])), Usd(10 + 30 + 500 + 7_000));
        }
    }
    #[test]
    fn a_wrapped_ring_is_read_in_full() {
        let mut ring = VecDeque::with_capacity(4);
        ring.extend((0..4).map(|_| (0, balance(100))));
        ring.pop_front();
        ring.push_back((0, balance(500)));
        assert!(!ring.as_slices().1.is_empty());
        assert_eq!(total(&ledger(L1Map::Small(ring)), &ME, &prices(&[])), Usd(8));
    }
    #[test]
    fn only_some_tokens_are_capped() {
        for (token, want) in [(1, CAP + 1), (2, CAP), (3, CAP + 1), (4, CAP)] {
            assert_eq!(total(&ledger(rows(&[(token, CAP + 1)])), &ME, &prices(&[1; 5])), Usd(want));
        }
    }
    #[test]
    fn missing_user_price_or_value_counts_as_zero() {
        assert_eq!(total(&ledger(rows(&[(0, 100)])), &[9; 20], &prices(&[])), Usd(0));
        assert_eq!(total(&ledger(rows(&[(2, 100)])), &ME, &prices(&[1; 2])), Usd(0));
        assert_eq!(total(&ledger(rows(&[(1, u64::MAX)])), &ME, &prices(&[2; 2])), Usd(0));
    }
    #[test]
    fn the_sum_saturates() {
        assert_eq!(total(&ledger(rows(&[(0, 500), (1, u64::MAX)])), &ME, &prices(&[1; 2])), Usd(u64::MAX));
    }
    #[test]
    #[should_panic]
    fn unknown_token() {
        total(&ledger(rows(&[(5, 1)])), &ME, &prices(&[1; 6]));
    }
}
