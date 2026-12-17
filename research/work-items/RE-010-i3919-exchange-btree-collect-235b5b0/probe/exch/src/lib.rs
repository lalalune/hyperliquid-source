//! RE-010 probe for the exchange begin-block hook at #115 0x2dcf770 and its callee
//! 0x235b5b0 (MIT). Type and function names are inferred. Only the callee
//! Vec::from_iter(btree_map::IntoIter) is compared; the hook itself is not matched.
use chrono::{NaiveDateTime, TimeDelta};
use std::collections::{BTreeMap, VecDeque};

/// 32-byte enum: VecDeque (cap, ptr, head, len) or, with the capacity niche
/// 0x8000000000000000 in word 0, a BTreeMap (root, height, len) at +8.
pub enum Store {
    Small(VecDeque<([u8; 20], NaiveDateTime)>),
    Large(BTreeMap<[u8; 20], NaiveDateTime>),
}

impl Store {
    pub fn retain<F: FnMut(&[u8; 20], &NaiveDateTime) -> bool>(&mut self, mut f: F) {
        match self {
            Store::Small(v) => {
                v.retain(|(k, t)| f(k, t));
            }
            Store::Large(m) => {
                m.retain(|k, t| f(k, t));
                if m.len() < 32 {
                    *self = Store::Small(std::mem::take(m).into_iter().collect());
                }
            }
        }
    }
}

fn nanos(secs: f64) -> TimeDelta {
    TimeDelta::nanoseconds(base::duration_from_seconds(secs).as_nanos().min(i64::MAX as u128) as i64)
}

#[unsafe(no_mangle)]
pub fn prune(s: &mut Store, secs: &f64, now: &NaiveDateTime) {
    s.retain(|_, t| support::saturating_add(t, nanos(*secs)) > *now);
}
