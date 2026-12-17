//! #115 validator history providers at 0x595e5c0 and 0x595c3a0.
//! The warning horizon uses the stake base for both kinds of query.
use std::collections::{btree_map, vec_deque};
use std::sync::atomic::{AtomicU64, Ordering};

/// Result of restricting a sorted history to rounds at or below the query.
#[repr(u64)]
pub enum Window<'a, T> {
    Empty,
    Ring(vec_deque::Iter<'a, (u64, T)>),
    Tree(btree_map::Range<'a, u64, T>),
}

#[inline(never)]
fn predecessor<'a, T>(tree: &mut btree_map::Range<'a, u64, T>) -> Option<(&'a u64, &'a T)> {
    tree.next_back()
}

impl<'a, T> Window<'a, T> {
    #[inline(always)]
    fn last_record(&mut self) -> Option<(&'a u64, &'a T)> {
        if let Self::Ring(rows) = self {
            return rows.next_back().map(|(key, value)| (key, value));
        }
        if let Self::Empty = self {
            return None;
        }
        let Self::Tree(tree) = self else { return None };
        predecessor(tree)
    }
}

/// Read the selected history again after a high-round warning.
pub trait History<T> {
    fn base(&self) -> u64;
    fn through(&self, round: u64) -> Window<'_, T>;
}

#[inline(always)]
// The overflow path in both providers recomputes the sum with saturation.
const fn advance(base: u64, delta: u64) -> u64 {
    let (sum, overflow) = base.overflowing_add(delta);
    if overflow {
        base.saturating_add(delta)
    } else {
        sum
    }
}

#[inline(always)]
pub const fn query_round(base: u64, round: u64) -> u64 {
    if round < advance(base, 2000) {
        base
    } else {
        let prior = round.wrapping_sub(200);
        if base > prior { base } else { prior }
    }
}

#[inline(always)]
fn warning_limit(stake_base: u64, execution: impl FnOnce() -> u64) -> u64 {
    let a = advance(stake_base, 2000);
    let b = advance(execution(), 200).saturating_add(1);
    if b > a { b } else { a }
}

/// Select the last snapshot at or below the provider's query round.
/// Both reads of the committed round must refer to the same fixed input.
/// The history accessor runs after the warning, which never rejects a query.
/// Failure carries the original committed round, even when the query was clamped.
#[inline(always)]
pub fn lookup<'a, T: 'a, H: History<T> + 'a, E>(
    read_round: impl Fn() -> u64,
    stake_base: u64,
    execution: impl FnOnce() -> u64,
    warnings: &AtomicU64,
    warn: impl FnOnce(u64),
    history: impl FnOnce() -> &'a H,
    missing: impl FnOnce(u64) -> E,
) -> Result<&'a T, E> {
    let limit = warning_limit(stake_base, execution);
    if read_round() >= limit {
        warnings.fetch_add(1, Ordering::Relaxed);
        warn(limit);
    }
    let round = read_round();
    let history = history();
    let query = query_round(history.base(), round);
    history
        .through(query)
        .last_record()
        .map(|(_, value)| value)
        .ok_or_else(|| missing(round))
}
