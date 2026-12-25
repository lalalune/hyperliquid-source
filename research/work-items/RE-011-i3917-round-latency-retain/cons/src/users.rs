//! Second users of helpers that the node calls out of line.
use crate::rounds::{Address, Round, Stats};
use base::l1_map::L1Map;
use std::collections::{BTreeMap, BTreeSet};

#[inline(never)]
pub fn find(map: &L1Map<Address, Stats>, user: &Address) -> bool { map.get(user).is_some() }
#[inline(never)]
pub fn copy(set: &BTreeSet<Address>) -> BTreeSet<Address> { set.clone() }
#[inline(never)]
pub fn remove(set: &mut BTreeSet<Address>, user: &Address) -> bool { set.remove(user) }
#[inline(never)]
pub fn take(map: &mut BTreeMap<u64, Round>, k: u64) -> Option<Round> { map.remove(&k) }
#[inline(never)]
pub fn each(set: BTreeSet<Address>, f: fn(Address)) { for a in set { f(a) } }
#[inline(never)]
pub fn observe(s: &mut Stats, x: f64) { s.ema.observe(x, s.last, s.last) }
