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
    #[inline(always)]
    pub fn find<'a, const S: u8>(name: &str, tracker: &'a OutcomeTracker) -> Result<(Addr, &'a Deployer), L1Error> {
        to_result(tracker.deployers.iter().find(|(_, d)| d.name == name).filter(|(_, d)| d.status != VenueStatus::Pending))
    }
    #[inline(never)]
    pub fn check_venue(name: &str, tracker: &OutcomeTracker) -> Result<Addr, L1Error> {
        find::<0>(name, tracker).map(|(u, _)| u)
    }
    #[inline(never)]
    pub fn find2<'a>(name: &str, tracker: &'a OutcomeTracker) -> Result<(Addr, &'a Deployer), L1Error> { find::<1>(name, tracker) }
}

fn main() {
    black_box(handler::drop_c as *const ());
    black_box(handler::drop_d as *const ());
    black_box(handler::find2 as *const ());
    black_box(handler::check_venue as *const ());
}
