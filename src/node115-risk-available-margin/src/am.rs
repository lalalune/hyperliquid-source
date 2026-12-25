//! Node 115 0x3beb700, UserState::available_margin (risk, issue 3916). MIT.
//! Rebuilt by research/work-items/RE-007-node115-risk-available-margin/verify.py.
use crate::margin_resolver::Store;
use crate::margin_user_state::MarginRequirement;
use crate::position_summary::{report_saturation, summary, Position, Summary};
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU8;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

pub struct Row {
    pub w: [u64; 4],
    pub px: i64,
    pub z: [u64; 7],
}
pub struct Oracle {
    pub rows: Vec<Row>,
}
impl Oracle {
    #[inline]
    pub fn px(&self, asset: u64) -> i64 {
        self.rows[(asset % 10000) as usize].px
    }
}

#[repr(C)]
pub struct UserState {
    pub positions: L1Map<u64, Position>,
    pub other: [u64; 5],
    pub balance: i64,
}

pub struct Cross {
    pub account_value: i64,
    pub margin_used: u64,
    pub ntl: u64,
    pub other: i64,
}

pub enum L1Iter<'a, K, V> {
    Large(std::collections::btree_map::Iter<'a, K, V>),
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
}
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Large(it) => it.next(),
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        match self {
            Self::Small(d) => L1Iter::Small(d.iter()),
            Self::Large(m) => L1Iter::Large(m.iter()),
        }
    }
}

#[inline]
fn add_i(a: i64, b: i64) -> i64 {
    let (r, overflow) = a.overflowing_add(b);
    if overflow {
        report_saturation(0);
        a.saturating_add(b)
    } else {
        r
    }
}

#[inline]
fn add_u(a: u64, b: u64) -> u64 {
    let (r, overflow) = a.overflowing_add(b);
    if overflow {
        report_saturation(0);
        a.saturating_add(b)
    } else {
        r
    }
}

/// Clean-room model of node 115 0x3beb980 (994 B), called through the GOT by
/// 0x3beb700. Seeds account value and the fourth word from the balance at +0x48,
/// walks the positions (the btree arm calls Iter::next 0x37c5ba0 in the target),
/// skips non-cross positions unless all, and sums the per-position figures
/// with saturating, reported adds.
#[inline(never)]
pub fn cross_summary(s: &UserState, all: bool, req: MarginRequirement, cap: NonZeroU8, o: &Oracle, st: &Store) -> Cross {
    let mut c = Cross { account_value: s.balance, margin_used: 0, ntl: 0, other: s.balance };
    for (asset, pos) in s.positions.iter() {
        if !all && pos.mode == 1 {
            continue;
        }
        let pos = *pos;
        let (iso, f) = match summary(&pos, o.px(*asset), req, cap, st) {
            Summary::Isolated(d, f) => (d.balance, f),
            Summary::Cross(f) => (0, f),
        };
        c.account_value = add_i(c.account_value, f.0);
        c.margin_used = add_u(c.margin_used, f.1);
        c.ntl = add_u(c.ntl, f.2);
        c.other = add_i(c.other, iso);
    }
    c
}

impl UserState {
    #[inline]
    /// Borrowed lookup; the caller copies the 64-byte position (0x3beb88e).
    pub fn position(&self, asset: u64) -> Option<Position> {
        self.positions.get(&asset).copied()
    }

    /// Clean-room model of node 115 0x3beb700 (user_state.rs:89:60).
    /// None folds the whole account through 0x3beb980; Some(asset) summarises
    /// one isolated position through 0x448b800 and requires the isolated variant.
    pub fn available_margin(&self, asset: Option<u64>, req: MarginRequirement, cap: NonZeroU8, o: &Oracle, st: &Store) -> i64 {
        let (value, used) = match asset {
            Some(asset) => {
                let Some(pos) = self.position(asset) else { return 0 };
                match summary(&pos, o.px(asset), req, cap, st) {
                    Summary::Isolated(d, f) => (f.0, d.requirement),
                    Summary::Cross(_) => unreachable!(),
                }
            }
            None => {
                let c = cross_summary(self, false, req, cap, o, st);
                (c.account_value, c.margin_used)
            }
        };
        let used = i64::try_from(used).unwrap();
        let (r, overflow) = value.overflowing_sub(used);
        if overflow {
            report_saturation(0);
            value.saturating_sub(used)
        } else {
            r
        }
    }
}

/// One negative available margin: None for the cross account, Some(asset) for an
/// isolated position (48-byte element of the Vec built by node 115 0x3beb390).
pub struct Deficit {
    pub asset: Option<u64>,
    pub value: i64,
    pub user: [u8; 20],
}

impl UserState {
    /// Clean-room model of node 115 0x3beb390: cross available margin first, then
    /// every isolated position, keeping the negative ones.
    pub fn margin_deficits(&self, user: &[u8; 20], req: MarginRequirement, cap: NonZeroU8, o: &Oracle, st: &Store) -> Vec<Deficit> {
        let mut out = Vec::new();
        let value = self.available_margin(None, req, cap, o, st);
        if value < 0 {
            out.push(Deficit { asset: None, value, user: *user });
        }
        for (asset, pos) in self.positions.iter() {
            if pos.mode != 1 {
                continue;
            }
            let value = self.available_margin(Some(*asset), req, cap, o, st);
            if value < 0 {
                out.push(Deficit { asset: Some(*asset), value, user: *user });
            }
        }
        out
    }
}

/// Clean-room model of node 115 0x3bebd70 (898 B): the initial-margin shortfall
/// of the account. Starts from the balance at +0x48, adds notional minus initial
/// requirement for cross positions and for isolated positions whose value is
/// below their requirement, and returns how far the total is below zero.
pub fn initial_shortfall(s: &UserState, o: &Oracle) -> i64 {
    let mut acc = s.balance;
    for (asset, pos) in s.positions.iter() {
        let price = o.px(*asset);
        let signed = if price < 0 { None } else { price.checked_mul(pos.size) }.unwrap();
        let requirement = signed.unsigned_abs() / u64::from(pos.leverage.get());
        if pos.mode == 1 {
            let value = add_i(signed, pos.balance);
            let requirement = to_i(requirement);
            if value < requirement {
                acc = sub_i(add_i(acc, value), requirement);
            }
        } else {
            let total = add_i(acc, signed);
            acc = sub_i(total, to_i(requirement));
        }
    }
    0i64.saturating_sub(acc).max(0)
}

#[inline]
fn to_i(x: u64) -> i64 {
    i64::try_from(x).unwrap()
}

#[inline]
fn sub_i(a: i64, b: i64) -> i64 {
    let (r, overflow) = a.overflowing_sub(b);
    if overflow {
        report_saturation(0);
        a.saturating_sub(b)
    } else {
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::margin_resolver::CustomTables;
    use std::num::NonZeroU32;

    fn store() -> Store {
        Store { prefix: [0; 6], custom: CustomTables::Tree(Default::default()), unknown: 0, default_metadata: 0 }
    }

    fn pos(mode: u32, balance: i64, size: i64) -> Position {
        Position { mode, leverage: NonZeroU32::new(4).unwrap(), balance, size, unknown: [0; 4], table_id: 0 }
    }

    fn oracle() -> Oracle {
        Oracle { rows: (0..3).map(|i| Row { w: [0; 4], px: 10 * (i + 1), z: [0; 7] }).collect() }
    }

    fn cap() -> NonZeroU8 {
        NonZeroU8::new(10).unwrap()
    }

    #[test]
    fn missing_position_is_zero() {
        let s = UserState { positions: L1Map::Small(VecDeque::new()), other: [0; 5], balance: 0 };
        assert_eq!(s.available_margin(Some(1), MarginRequirement::Initial, cap(), &oracle(), &store()), 0);
    }

    #[test]
    fn isolated_value_minus_requirement_in_both_layouts() {
        let o = oracle();
        let small = UserState { positions: L1Map::Small(VecDeque::from([(10_001, pos(1, 100, 8))])), other: [0; 5], balance: 0 };
        let large = UserState { positions: L1Map::Large(BTreeMap::from([(10_001, pos(1, 100, 8))])), other: [0; 5], balance: 0 };
        for s in [small, large] {
            // px = rows[10_001 % 10_000] = 20, notional 160, value 260, initial 160 / 4 = 40.
            assert_eq!(s.available_margin(Some(10_001), MarginRequirement::Initial, cap(), &o, &store()), 220);
        }
    }

    #[test]
    #[should_panic(expected = "unreachable")]
    fn cross_position_in_isolated_query_panics() {
        let s = UserState { positions: L1Map::Small(VecDeque::from([(0, pos(0, 1, 1))])), other: [0; 5], balance: 0 };
        s.available_margin(Some(0), MarginRequirement::Zero, cap(), &oracle(), &store());
    }

    #[test]
    fn cross_query_uses_fold() {
        let s = UserState { positions: L1Map::Small(VecDeque::new()), other: [0; 5], balance: 0 };
        assert_eq!(s.available_margin(None, MarginRequirement::Zero, cap(), &oracle(), &store()), 0);
    }

    fn cross(s: &UserState, all: bool) -> [u64; 4] {
        let c = cross_summary(s, all, MarginRequirement::Initial, cap(), &oracle(), &store());
        [c.account_value as u64, c.margin_used, c.ntl, c.other as u64]
    }

    #[test]
    fn fold_seeds_from_balance() {
        let s = UserState { positions: L1Map::Small(VecDeque::new()), other: [0; 5], balance: 7 };
        assert_eq!(cross(&s, false), [7, 0, 0, 7]);
    }

    #[test]
    fn fold_skips_isolated_unless_all_and_layouts_agree() {
        let base = [(0, pos(0, 0, 8)), (1, pos(0, 0, -3))];
        let with_iso = [(0, pos(0, 0, 8)), (1, pos(0, 0, -3)), (2, pos(1, 100, 2))];
        let small = |v: &[(u64, Position)]| UserState { positions: L1Map::Small(v.iter().copied().collect()), other: [0; 5], balance: 5 };
        let large = |v: &[(u64, Position)]| UserState { positions: L1Map::Large(v.iter().copied().collect()), other: [0; 5], balance: 5 };
        assert_eq!(cross(&small(&with_iso), false), cross(&small(&base), false));
        assert_eq!(cross(&large(&with_iso), false), cross(&small(&with_iso), false));
        assert_eq!(cross(&large(&with_iso), true), cross(&small(&with_iso), true));
        assert_ne!(cross(&small(&with_iso), true), cross(&small(&base), true));
    }

    #[test]
    fn deficits_list_cross_then_negative_isolated() {
        let o = oracle();
        let healthy = UserState { positions: L1Map::Small(VecDeque::from([(1, pos(1, 100, 8))])), other: [0; 5], balance: 0 };
        assert!(healthy.margin_deficits(&[7; 20], MarginRequirement::Initial, cap(), &o, &store()).is_empty());
        let broke = UserState { positions: L1Map::Large(BTreeMap::from([(1, pos(1, -500, 8))])), other: [0; 5], balance: -3 };
        let got = broke.margin_deficits(&[7; 20], MarginRequirement::Initial, cap(), &o, &store());
        assert_eq!(got.iter().map(|d| d.asset).collect::<Vec<_>>(), vec![None, Some(1)]);
        assert!(got.iter().all(|d| d.value < 0 && d.user == [7; 20]));
        assert_eq!(got[0].value, -3);
        assert_eq!(got[1].value, broke.available_margin(Some(1), MarginRequirement::Initial, cap(), &o, &store()));
    }

    #[test]
    fn deficits_propagate_isolated_bounds_failure_before_and_after_first_push() {
        // Row 3 is just outside the oracle. The cross pass must skip it.
        for balance in [0, -3] {
            let state = UserState {
                positions: L1Map::Small(VecDeque::from([(3, pos(1, -500, 8))])),
                other: [0; 5],
                balance,
            };
            let collect = |o: &Oracle| {
                state.margin_deficits(&[7; 20], MarginRequirement::Initial, cap(), o, &store())
            };
            let mut o = oracle();
            assert_eq!(state.available_margin(None, MarginRequirement::Initial, cap(), &o, &store()), balance);
            assert!(std::panic::catch_unwind(|| collect(&o)).is_err());
            o.rows.push(Row { w: [0; 4], px: 40, z: [0; 7] });
            let rows = collect(&o);
            assert_eq!(rows.len(), if balance < 0 { 2 } else { 1 });
            let last = rows.last().unwrap();
            assert_eq!((last.asset, last.value), (Some(3), -260));
        }
    }

    #[test]
    fn shortfall_counts_cross_and_underwater_isolated() {
        let o = oracle();
        let empty = UserState { positions: L1Map::Small(VecDeque::new()), other: [0; 5], balance: -9 };
        assert_eq!(initial_shortfall(&empty, &o), 9);
        let rich = UserState { positions: L1Map::Small(VecDeque::new()), other: [0; 5], balance: 9 };
        assert_eq!(initial_shortfall(&rich, &o), 0);
        // px(0) = 10: cross size -8 gives notional -80, requirement 80 / 4 = 20: 0 - 80 - 20 = -100.
        let cross = [(0, pos(0, 0, -8))];
        // px(1) = 20: isolated size 8, balance -200 gives value -40 < 40, adds -40 - 40.
        let both = [(0, pos(0, 0, -8)), (1, pos(1, -200, 8))];
        // isolated with value 260 >= 40 is skipped.
        let healthy = [(0, pos(0, 0, -8)), (1, pos(1, 100, 8))];
        for (v, want) in [(&cross[..], 100), (&both[..], 180), (&healthy[..], 100)] {
            let small = UserState { positions: L1Map::Small(v.iter().copied().collect()), other: [0; 5], balance: 0 };
            let large = UserState { positions: L1Map::Large(v.iter().copied().collect()), other: [0; 5], balance: 0 };
            assert_eq!(initial_shortfall(&small, &o), want);
            assert_eq!(initial_shortfall(&large, &o), want);
        }
    }
}
