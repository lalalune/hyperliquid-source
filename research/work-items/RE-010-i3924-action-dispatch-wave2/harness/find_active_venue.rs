#![forbid(unsafe_code)]
#![allow(dead_code)]

use ext_types::{Addr, Deployer, L1Error, VenueStatus};
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct Iter<'a, K, V> {
    entries: Entries<'a, K, V>,
}

enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

#[inline(never)]
fn next_large<'a, K, V>(entries: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    entries.next()
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
            Entries::Large(e) => next_large(e),
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            entries: match self {
                L1Map::Small(e) => Entries::Small(e.iter()),
                L1Map::Large(e) => Entries::Large(e.iter()),
            },
        }
    }
}

#[repr(C)]
pub struct OutcomeTracker {
    pub pad: [u8; 0x140],
    pub deployers: L1Map<Addr, Deployer>,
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

    fn to_result<'a>(
        opt: Option<(&'a Addr, &'a Deployer)>,
    ) -> Result<(Addr, &'a Deployer), L1Error> {
        opt.map(|(&u, d)| (u, d))
            .ok_or(L1Error::CustomStr("invalid venue"))
    }

    #[inline(never)]
    pub fn find_active_venue<'a>(
        name: &str,
        tracker: &'a OutcomeTracker,
    ) -> Result<(Addr, &'a Deployer), L1Error> {
        to_result(
            tracker
                .deployers
                .iter()
                .find(|(_, d)| d.name == name)
                .filter(|(_, d)| d.status == VenueStatus::Active),
        )
    }
}

fn main() {
    black_box(handler::drop_c as *const ());
    black_box(handler::drop_d as *const ());
    black_box(handler::find_active_venue as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_deployer(name: &str, status: VenueStatus) -> Deployer {
        Deployer {
            name: name.to_string(),
            pad: [0; 6],
            pad2: 0,
            status,
            pad3: [0; 3],
        }
    }

    #[test]
    fn small_map_finds_active_and_rejects_inactive_or_missing() {
        let mut vd = VecDeque::new();
        vd.push_back((Addr([1u8; 20]), mk_deployer("alpha", VenueStatus::Pending)));
        vd.push_back((Addr([2u8; 20]), mk_deployer("beta", VenueStatus::Active)));
        vd.push_back((Addr([3u8; 20]), mk_deployer("gamma", VenueStatus::Disabled)));
        let tracker = OutcomeTracker {
            pad: [0; 0x140],
            deployers: L1Map::Small(vd),
        };
        let (addr, dep) = handler::find_active_venue("beta", &tracker).expect("active venue");
        assert_eq!(addr, Addr([2u8; 20]));
        assert_eq!(dep.name, "beta");
        assert!(matches!(
            handler::find_active_venue("alpha", &tracker),
            Err(L1Error::CustomStr("invalid venue"))
        ));
        assert!(matches!(
            handler::find_active_venue("gamma", &tracker),
            Err(L1Error::CustomStr("invalid venue"))
        ));
        assert!(matches!(
            handler::find_active_venue("missing", &tracker),
            Err(L1Error::CustomStr("invalid venue"))
        ));
    }

    #[test]
    fn large_map_finds_active_and_rejects_inactive_or_missing() {
        let mut bm = BTreeMap::new();
        bm.insert(Addr([10u8; 20]), mk_deployer("one", VenueStatus::Active));
        bm.insert(Addr([20u8; 20]), mk_deployer("two", VenueStatus::Disabled));
        let tracker = OutcomeTracker {
            pad: [0; 0x140],
            deployers: L1Map::Large(bm),
        };
        let (addr, dep) = handler::find_active_venue("one", &tracker).expect("active venue");
        assert_eq!(addr, Addr([10u8; 20]));
        assert_eq!(dep.status, VenueStatus::Active);
        assert!(matches!(
            handler::find_active_venue("two", &tracker),
            Err(L1Error::CustomStr("invalid venue"))
        ));
        assert!(matches!(
            handler::find_active_venue("none", &tracker),
            Err(L1Error::CustomStr("invalid venue"))
        ));
    }

    #[test]
    fn stops_at_first_name_match_even_if_later_entry_active() {
        let mut vd = VecDeque::new();
        vd.push_back((Addr([4u8; 20]), mk_deployer("dup", VenueStatus::Pending)));
        vd.push_back((Addr([5u8; 20]), mk_deployer("dup", VenueStatus::Active)));
        let tracker = OutcomeTracker {
            pad: [0; 0x140],
            deployers: L1Map::Small(vd),
        };
        assert!(matches!(
            handler::find_active_venue("dup", &tracker),
            Err(L1Error::CustomStr("invalid venue"))
        ));
    }
}
