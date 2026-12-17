//! Node #115 0x3c17fc0. Iterate a single user's physical token ledger.
//! The caller supplies well-formed token metadata and a unique row per token.
use super::{
    reward_rows::{RewardsMut, TokenRewards},
    volume_fold,
};
use std::collections::{BTreeMap, HashMap, VecDeque};

#[derive(Debug)]
pub enum Ledger {
    Deque(VecDeque<(u64, TokenRewards)>),
    Tree(BTreeMap<u64, TokenRewards>),
}

impl Ledger {
    fn iter_mut(&mut self) -> Rows<'_> {
        Rows(match self {
            Self::Deque(d) => RewardsMut::Deque(d.iter_mut()),
            Self::Tree(t) => RewardsMut::Tree(t.iter_mut()),
        })
    }
}

#[repr(C)]
pub struct User {
    before: [u64; 20],
    pub ledger: Ledger,
    after: [u64; 4],
}

impl User {
    pub fn new(ledger: Ledger) -> Self {
        Self {
            before: [0; 20],
            ledger,
            after: [0; 4],
        }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct Tracker {
    before: [u64; 22],
    pub users: HashMap<[u8; 20], User>,
}

#[inline(never)]
fn lookup<'a>(map: &'a mut HashMap<[u8; 20], User>, user: &[u8; 20]) -> Option<&'a mut User> {
    map.get_mut(user)
}

/// Tags written by the reward writer, including the successful vector case.
#[derive(Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Claims {
    Empty = 0xaa,
    Dust = 0xab,
    Paid(Vec<(u64, u64)>) = 0x1a2,
}

/// Projection of bytes 0x48 and 0x49 of a token record.
pub struct Metadata {
    pub decimals: u8,
    pub width: u8,
}

pub struct Prices(pub Vec<Metadata>);

impl Prices {
    #[inline(never)]
    pub fn denominator(&self, token: u64) -> u64 {
        power(self.0[0].width, self.0[token as usize].decimals)
    }
}

#[inline(never)]
fn scale(amount: u64, token: u64, denom: u64, ceil: bool, prices: &Prices) -> Option<u64> {
    let meta = metadata(prices, token);
    let num = u128::from(amount) * u128::from(power(meta.width, meta.decimals));
    let denom = denom as u128;
    let q = if ceil {
        num.div_ceil(denom)
    } else {
        num / denom
    };
    q.try_into().ok()
}

impl Tracker {
    /// Only nonzero balances request a conversion. A successful claim takes
    /// precedence over any dust. Missing or invalid metadata can panic after
    /// previous rows have been updated, as there is no rollback here.
    pub fn claim_rewards(&mut self, user: &[u8; 20], prices: &Prices) -> Claims {
        let Some(state) = lookup(&mut self.users, user) else {
            return Claims::Empty;
        };
        let mut claims = Vec::new();
        let mut saw_pending = false;
        for (&key, cell) in state.ledger.iter_mut() {
            let pending = cell.pending;
            if pending == 0 {
                continue;
            }
            saw_pending = true;
            let denom = prices.denominator(key);
            if let Some(min) = scale(100_000_000, key, denom, false, prices) {
                if pending >= min {
                    cell.pending = 0;
                    let old = cell.claimed;
                    cell.claimed = match old.checked_add(pending) {
                        Some(q) => q,
                        None => {
                            volume_fold::report_overflow(0);
                            old.saturating_add(pending)
                        }
                    };
                    claims.push((key, pending));
                }
            }
        }
        if claims.is_empty() {
            if saw_pending {
                Claims::Dust
            } else {
                Claims::Empty
            }
        } else {
            Claims::Paid(claims)
        }
    }
}

/// Apply the token scale and return None if the quotient cannot narrow.
/// Requires a nonzero denominator and a representable decimal scale.
pub fn quote(amount: u64, token: u64, denom: u64, ceil: bool, prices: &Prices) -> Option<u64> {
    scale(amount, token, denom, ceil, prices)
}

#[inline(never)]
fn next_token<'a>(rows: &mut RewardsMut<'a>) -> Option<(&'a u64, &'a mut TokenRewards)> {
    rows.next()
}

// Separate the writer's direct call from the public iterator symbol.
// The probe checks this call site, not the extra forwarding hop.
struct Rows<'a>(RewardsMut<'a>);

impl<'a> Iterator for Rows<'a> {
    type Item = (&'a u64, &'a mut TokenRewards);
    fn next(&mut self) -> Option<Self::Item> {
        next_token(&mut self.0)
    }
}

#[inline(never)]
pub fn metadata(prices: &Prices, token: u64) -> &Metadata {
    &prices.0[token as usize]
}

fn power(width: u8, decimals: u8) -> u64 {
    let exponent = width
        .checked_sub(decimals)
        .expect("negative token exponent");
    10u64
        .checked_pow(u32::from(exponent))
        .expect("token scale overflow")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    const USER: [u8; 20] = [9; 20];

    fn row(key: u64, pending: u64, claimed: u64) -> (u64, TokenRewards) {
        let mut cell = TokenRewards::default();
        cell.pending = pending;
        cell.claimed = claimed;
        (key, cell)
    }

    fn decimals(width: u8) -> Metadata {
        Metadata { decimals: 0, width }
    }

    #[test]
    fn writer_offsets_and_missing_user() {
        assert_eq!(offset_of!(Tracker, users), 0xb0);
        assert_eq!(offset_of!(User, ledger), 0xa0);
        assert_eq!(size_of::<User>(), 224);
        assert_eq!(size_of::<Rows<'_>>(), 72);
        assert_eq!(size_of::<Claims>(), 32);
        let mut tracker = Tracker::default();
        assert_eq!(tracker.claim_rewards(&USER, &Prices(vec![])), Claims::Empty);
        assert!(tracker.users.is_empty());
    }

    #[test]
    fn exact_floor_dust_carry_and_second_claim() {
        let prices = Prices(vec![decimals(8), decimals(2), decimals(0), decimals(19)]);
        for tree in [false, true] {
            let input = [
                row(0, 99_999_999, 0),
                row(1, 100, u64::MAX - 99),
                row(2, 2, 4),
                row(3, 0, 9),
            ];
            let ledger = if tree {
                Ledger::Tree(input.into_iter().collect())
            } else {
                Ledger::Deque(input.into_iter().collect())
            };
            let mut tracker = Tracker::default();
            tracker.users.insert(USER, User::new(ledger));
            assert_eq!(
                tracker.claim_rewards(&USER, &prices),
                Claims::Paid(vec![(1, 100), (2, 2)])
            );
            assert_eq!(tracker.claim_rewards(&USER, &prices), Claims::Dust);
            let rows = tracker
                .users
                .get_mut(&USER)
                .unwrap()
                .ledger
                .iter_mut()
                .map(|(&k, v)| (k, v.pending, v.claimed))
                .collect::<Vec<_>>();
            assert_eq!(
                rows,
                [(0, 99_999_999, 0), (1, 0, u64::MAX), (2, 0, 6), (3, 0, 9)]
            );
        }
    }

    #[test]
    fn non_fitting_floor_and_zero_skip() {
        let mut tracker = Tracker::default();
        let prices = Prices(vec![decimals(0), decimals(19)]);
        tracker.users.insert(
            USER,
            User::new(Ledger::Tree([row(1, u64::MAX, 0), row(2, 0, 0)].into())),
        );
        assert_eq!(tracker.claim_rewards(&USER, &prices), Claims::Dust);
        assert_eq!(quote(100_000_000, 1, 1, false, &prices), None);
        assert_eq!(quote(5, 0, 2, false, &prices), Some(2));
        assert_eq!(quote(5, 0, 2, true, &prices), Some(3));
    }

    #[test]
    fn ring_and_tree_keep_order_through_vector_growth() {
        let prices = Prices((0..40).map(|_| decimals(8)).collect());
        for tree in [false, true] {
            let mut ring = VecDeque::with_capacity(32);
            for k in 0..32 {
                ring.push_back(row(k, 100_000_000 + k, 0));
            }
            for k in 32..40 {
                ring.pop_front();
                ring.push_back(row(k, 100_000_000 + k, 0));
            }
            assert!(!ring.as_slices().1.is_empty());
            let ledger = if tree {
                Ledger::Tree(ring.into_iter().rev().collect())
            } else {
                Ledger::Deque(ring)
            };
            let mut tracker = Tracker::default();
            tracker.users.insert(USER, User::new(ledger));
            assert_eq!(
                tracker.claim_rewards(&USER, &prices),
                Claims::Paid((8..40).map(|k| (k, 100_000_000 + k)).collect())
            );
            assert_eq!(tracker.claim_rewards(&USER, &prices), Claims::Empty);
        }
    }

    #[test]
    fn a_later_bad_exponent_keeps_prior_writes() {
        let mut tracker = Tracker::default();
        tracker.users.insert(
            USER,
            User::new(Ledger::Tree([row(0, 100_000_000, 0), row(1, 1, 0)].into())),
        );
        let prices = Prices(vec![
            decimals(8),
            Metadata {
                decimals: 3,
                width: 2,
            },
        ]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tracker.claim_rewards(&USER, &prices)
        }));
        assert!(result.is_err());
        let rows = tracker
            .users
            .get_mut(&USER)
            .unwrap()
            .ledger
            .iter_mut()
            .map(|(_, v)| (v.pending, v.claimed))
            .collect::<Vec<_>>();
        assert_eq!(rows, [(0, 100_000_000), (1, 0)]);
    }
}
