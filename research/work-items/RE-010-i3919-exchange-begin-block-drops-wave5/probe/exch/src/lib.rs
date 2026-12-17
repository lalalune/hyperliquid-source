//! RE-010 probe (MIT) for the exchange begin-block drop 0x2c8e550: drop_in_place of the
//! into-iterator of a small map from u64 to the prune Store (btree_map::IntoIter or
//! vec_deque::IntoIter). The prune code of RE-010-i3919-exchange-prune-retain-callees is kept:
//! without it the probe does not inline VecDeque's Drop into this function (scratch probes).
extern crate base;
use chrono::{NaiveDateTime, TimeDelta};
use std::collections::{BTreeMap, VecDeque};

/// 32-byte enum: VecDeque (cap, ptr, head, len) or, with the capacity niche
/// 0x8000000000000000 in word 0, a BTreeMap (root, height, len) at +8.
pub enum Store {
    Small(VecDeque<([u8; 20], NaiveDateTime)>),
    Large(BTreeMap<[u8; 20], NaiveDateTime>),
}

impl Store {
    fn shrink(&mut self) {
        if let Store::Large(m) = self && m.len() < 32 {
            *self = Store::Small(std::mem::take(m).into_iter().collect());
        }
    }
    pub fn retain<F: FnMut(&[u8; 20], &NaiveDateTime) -> bool>(&mut self, mut f: F) {
        match self {
            Store::Small(v) => {
                v.retain(|(k, t)| f(k, t));
                self.shrink();
            }
            Store::Large(m) => {
                m.retain(move |k, t| f(k, t));
                self.shrink();
            }
        }
    }
}

#[unsafe(no_mangle)]
pub fn prune(s: &mut Store, secs: &f64, now: &NaiveDateTime) {
    s.retain(|_, t| support::add_seconds(t, *secs) > *now);
}

pub enum StoreMapIter {
    Large(std::collections::btree_map::IntoIter<u64, Store>),
    Small(std::collections::vec_deque::IntoIter<(u64, Store)>),
}
#[unsafe(no_mangle)]
pub fn drop_smi(x: Box<StoreMapIter>) -> Box<dyn std::any::Any> { x }
