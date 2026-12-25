//! Second callers, a build device. MIT.
use crate::{recent::*, time::*};
#[inline(never)] pub fn other(r: &mut Recent, k: Key, t: Time, rows: &[Option<Node>]) -> Option<u64> { r.queue.push_back((k, t)); let v = r.keys.insert(k, 3); r.prune(&t, 3.5, rows); r.prune(&t, r.v[0] as f64, rows); v.or(r.keys.remove(&Key { hi: std::cmp::Reverse(1), lo: 2 })) }
#[inline(never)] pub fn two(r: &mut Recent, k: Key) -> (Key, u64) { let a = r.keys.remove(&k); match r.keys.entry(k) { crate::l1_map::Entry::Occupied(e) => e.remove_entry(), _ => (k, a.unwrap_or(1)) } }
