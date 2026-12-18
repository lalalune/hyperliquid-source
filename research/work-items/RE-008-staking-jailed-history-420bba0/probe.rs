// SPDX-License-Identifier: MIT
// RE-008 #3928. History layout and helper models adapted from
// RE-009-node115-abci-history-record, due check from staking identity batch 22.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Addr = [u8; 20];

pub enum History<V> {
    Small(VecDeque<(u64, V)>),
    Large(BTreeMap<u64, V>),
}

// These two mutating helpers model the interfaces. Only Tracker::record is compared.
impl<V> History<V> {
    pub fn len(&self) -> usize {
        match self {
            History::Small(d) => d.len(),
            History::Large(m) => m.len(),
        }
    }

    #[inline(never)]
    pub fn insert(&mut self, k: u64, v: V) -> Option<V> {
        match self {
            History::Small(d) => {
                if let Some(e) = d.iter_mut().find(|e| e.0 == k) {
                    return Some(std::mem::replace(&mut e.1, v));
                }
                if d.len() >= 32 {
                    let m: BTreeMap<u64, V> = std::mem::take(d).into_iter().collect();
                    *self = History::Large(m);
                    return self.insert(k, v);
                }
                let i = d.partition_point(|row| row.0 < k);
                d.insert(i, (k, v));
                None
            }
            History::Large(m) => m.insert(k, v),
        }
    }

    #[inline(never)]
    pub fn pop_first(&mut self) -> Option<(u64, V)> {
        match self {
            History::Small(d) => d.pop_front(),
            History::Large(m) => m.pop_first(),
        }
    }
}

#[repr(C)]
pub struct Tracker {
    pub history: History<BTreeSet<Addr>>,
    pub opaque: u64,
    pub period: u64,
    pub current: BTreeSet<Addr>,
    pub max: usize,
}

impl Tracker {
    #[inline(never)]
    pub fn record(&mut self, h: u64) {
        let latest = match &self.history {
            History::Small(d) => d.back().map(|e| e.0),
            History::Large(t) => t.last_key_value().map(|(&k, _)| k),
        };
        if let Some(k) = latest {
            let (next, wrap) = self.period.overflowing_add(k);
            let due = if wrap {
                self.period.saturating_add(k)
            } else {
                next
            };
            if h < due {
                return;
            }
        }
        self.history.insert(h, self.current.clone());
        while self.history.len() > self.max {
            self.history.pop_first();
        }
    }
}

#[unsafe(no_mangle)]
pub fn snapshot(t: &mut Tracker, h: u64) {
    t.record(h);
}

#[unsafe(no_mangle)]
pub fn drop_sets(a: BTreeSet<Addr>, b: BTreeSet<Addr>) {
    drop(a);
    drop(b);
}

#[cfg(not(test))]
fn main() {}
