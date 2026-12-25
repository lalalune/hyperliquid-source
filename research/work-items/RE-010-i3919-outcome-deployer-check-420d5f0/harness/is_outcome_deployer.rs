//! Clean-room MIT reconstruction of Node #115 `exchange` (`#3919`) FDE
//! `0x420d5f0..0x420d7e8` (504 B, `OutcomeTracker::is_outcome_deployer`,
//! called by `Exchange<LiveAux/SimAux>::register_outcome_deployer` at `0x55da852` / `0x55dab82`).
#![forbid(unsafe_code)]
#![allow(dead_code)]

use ext_types::{Addr, Deployer, L1Error, bsearch};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl L1Map<Addr, Deployer> {
    #[inline(always)]
    pub fn get(&self, key: &mut Addr) -> Option<&Deployer> {
        match self {
            L1Map::Small(v) => bsearch(v, key)
                .ok()
                .and_then(|i| v.get(i))
                .map(|(_, val)| val),
            L1Map::Large(m) => m.get(key),
        }
    }
}

#[repr(C)]
pub struct OutcomeTracker {
    #[cfg(not(ctl_wrong_offset))]
    pub pad: [u8; 0x140],
    #[cfg(ctl_wrong_offset)]
    pub pad: [u8; 0x148],
    pub deployers: L1Map<Addr, Deployer>,
}

impl OutcomeTracker {
    #[inline(always)]
    pub fn check_outcome_deployer(&self, mut user: Addr) -> Result<(), L1Error> {
        #[cfg(not(ctl_wrong_err_len))]
        const MSG: &str = "not an outcome deployer";
        #[cfg(ctl_wrong_err_len)]
        const MSG: &str = "not an outcome deploy";
        self.deployers
            .get(&mut user)
            .map(|_| ())
            .ok_or(L1Error::CustomStr(MSG))
    }
}

pub mod handler {
    use super::*;

    #[inline(never)]
    pub fn drop_c(e: L1Error) {
        black_box(&e);
        drop(e);
    }

    #[inline(never)]
    pub fn drop_d(e: L1Error) {
        black_box(&e);
        drop(e);
    }

    #[inline(never)]
    pub fn is_outcome_deployer(user: &Addr, tracker: &OutcomeTracker) -> bool {
        tracker.check_outcome_deployer(*user).is_ok()
    }
}

fn main() {
    black_box(handler::drop_c as *const ());
    black_box(handler::drop_d as *const ());
    black_box(handler::is_outcome_deployer as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_deployer(name: &str) -> Deployer {
        Deployer {
            name: name.to_string(),
            pad: [0; 6],
            pad2: 0,
            status: 1,
            pad3: [0; 3],
        }
    }

    #[test]
    fn small_ring_lookup_hits_and_misses() {
        let a = Addr([1u8; 20]);
        let b = Addr([2u8; 20]);
        let c = Addr([3u8; 20]);
        let mut ring = VecDeque::new();
        ring.push_back((a, mk_deployer("a")));
        ring.push_back((c, mk_deployer("c")));
        let tracker = OutcomeTracker {
            pad: [0; 0x140],
            deployers: L1Map::Small(ring),
        };
        assert!(handler::is_outcome_deployer(&a, &tracker));
        assert!(!handler::is_outcome_deployer(&b, &tracker));
        assert!(handler::is_outcome_deployer(&c, &tracker));
    }

    #[test]
    fn large_btree_lookup_hits_and_misses() {
        let a = Addr([0x10; 20]);
        let b = Addr([0x20; 20]);
        let mut map = BTreeMap::new();
        map.insert(a, mk_deployer("alpha"));
        let tracker = OutcomeTracker {
            pad: [0; 0x140],
            deployers: L1Map::Large(map),
        };
        assert!(handler::is_outcome_deployer(&a, &tracker));
        assert!(!handler::is_outcome_deployer(&b, &tracker));
    }

    #[test]
    fn layout_offset_matches_node115() {
        assert_eq!(std::mem::offset_of!(OutcomeTracker, deployers), 0x140);
    }
}
