//! Limits and counters of the actions of an account.
use crate::state::*;
use base_l1::{L1Err, User};
use std::hint::black_box;

/// 0x239e390: only the use of the table is modelled.
#[inline(never)]
pub fn check_rate(user: User, s: &mut Exchange) -> Result<(), L1Err> {
    let usage = s.locus.usage.entry(user).or_default();
    if black_box(usage.a.count) > 3 { return black_box(Err(L1Err::NoDex)); }
    usage.actions = usage.actions.saturating_add(1);
    s.locus.actions = s.locus.actions.saturating_add(1);
    Ok(())
}
/// Another user of the table, so that its hash function stays a function; `insert` does not share the search of `entry`.
#[inline(never)]
pub fn reset(user: User, s: &mut Exchange) { s.locus.usage.insert(user, Default::default()); }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
