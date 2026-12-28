// SPDX-License-Identifier: MIT
// #3927, node #115, computed peer-address view at 0x5b2aa70.
// Only the accessed fields of the stake payload are modeled.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct Checkpoint {
    pub rest: [u64; 9],
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Owned<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for Owned<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(r) => r.next(),
            Self::Large(t) => t.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(r) => r.size_hint(),
            Self::Large(t) => t.size_hint(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = Owned<K, V>;

    #[inline]
    fn into_iter(self) -> Owned<K, V> {
        match self {
            Self::Small(r) => Owned::Small(r.into_iter()),
            Self::Large(t) => Owned::Large(t.into_iter()),
        }
    }
}

use std::{
    collections::{BTreeSet, btree_set},
    net::Ipv4Addr,
};
type Set = BTreeSet<Address>;
type Map = L1Map<Address, Ipv4Addr>;
// The profile key and value only need their stride and alignment here.
type Key = [u64; 3];
type Profile = [u64; 11];
#[repr(C)]
pub struct Stake {
    current: Checkpoint,
    history: L1Map<u64, Checkpoint>,
    pad0: [u64; 13],
    profiles: L1Map<Key, Profile>,
    pad1: [u64; 18],
    excluded: Set,
    pad2: [u64; 43],
    additional: Set,
}
#[repr(C)]
pub struct View {
    by_signer: Map,
    excluded: Set,
    main: Set,
    additional: Set,
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
fn iter<K, V>(m: &L1Map<K, V>) -> Iter<'_, K, V> {
    match m {
        L1Map::Small(q) => Iter::Small(q.iter()),
        L1Map::Large(t) => Iter::Large(t.iter()),
    }
}
#[repr(C)]
struct History<'a>(Iter<'a, u64, Checkpoint>, usize, &'a u8, &'a Stake);
#[repr(C)]
struct Signers<'a>(btree_set::Iter<'a, Address>, &'a Stake);
#[repr(C)]
struct Pairs<'a>(Iter<'a, Key, Profile>, &'a Set, &'a bool);
// These are Rust ABI boundaries with local names. The external helpers
// are identified by the caller, argument layouts and callee records.
unsafe extern "Rust" {
    fn project(c: &Checkpoint, ch: u8, s: &Stake) -> L1Map<Address, u64>;
    fn select(it: Owned<Address, u64>) -> Set;
    fn fold(it: History, set: &mut &mut Set);
    fn mains(ch: u8) -> &'static Set;
    fn signers(it: Signers) -> Set;
    fn pairs(it: Pairs) -> Vec<(Address, Ipv4Addr)>;
    fn ordered(v: Vec<(Address, Ipv4Addr)>) -> Map;
    fn excluded(it: btree_set::Iter<Address>) -> Set;
    fn finish(it: btree_set::IntoIter<Address>) -> Set;
}
#[unsafe(no_mangle)]
pub unsafe fn view(chain: u8, s: &Stake, local: Option<Address>) -> View {
    unsafe {
        let mut selected = select(project(&s.current, chain, s).into_iter());
        fold(History(iter(&s.history), 2, &chain, s), &mut &mut selected);
        let main = signers(Signers(mains(chain).iter(), s));
        let local_main = local.is_some_and(|k| main.contains(&k));
        let by_signer = ordered(pairs(Pairs(iter(&s.profiles), &selected, &local_main)));
        let excluded = excluded(s.excluded.iter());
        let main = finish(main.into_iter());
        let additional = s.additional.clone();
        View {
            by_signer,
            excluded,
            main,
            additional,
        }
    }
}
