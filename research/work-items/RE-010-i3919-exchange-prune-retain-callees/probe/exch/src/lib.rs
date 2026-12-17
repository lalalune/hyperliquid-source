//! RE-010 probe for the exchange begin-block hook at #115 0x2dcf770 (MIT). Type and
//! function names are inferred. Compared: the hook (here prune) and its callees
//! VecDeque::retain 0x24c2af0 and btree_map::ExtractIf::next 0x239afd0. The callee
//! 0x235b5b0 is compared by the btree-collect packet.
use chrono::NaiveDateTime;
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
