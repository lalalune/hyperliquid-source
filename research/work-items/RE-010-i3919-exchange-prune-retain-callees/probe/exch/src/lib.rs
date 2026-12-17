//! RE-010 probe for the exchange begin-block hook at #115 0x2dcf770 (MIT). Type and
//! function names are inferred. Compared: its callees VecDeque::retain 0x24c2af0 and
//! btree_map::ExtractIf::next 0x239afd0 (and 0x235b5b0 is unchanged from the
//! btree-collect packet). The hook body itself is not matched.
use chrono::NaiveDateTime;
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
                m.retain(move |k, t| f(k, t));
                if m.len() < 32 {
                    *self = Store::Small(std::mem::take(m).into_iter().collect());
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
pub fn prune(s: &mut Store, secs: &f64, now: &NaiveDateTime) {
    s.retain(|_, t| support::add_seconds(t, *secs) > *now);
}
