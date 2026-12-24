//! Outcome deployer lookup by venue name (node 115 0x420e150..0x420e465). Names are inferred.
pub use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);

/// Stand-in with the size, the two tags and a nontrivial drop of the target's error.
#[repr(u16)]
pub enum Error {
    Zero = 0,
    Boxed(Box<dyn Fn()>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    Text(String) = 0x160,
    Invalid(&'static str) = 0x191,
    /// Makes the size 0x70 and the tag of Ok 0x1a2.
    Last([u16; 3], [u128; 6]) = 0x1a1,
}

#[repr(C)]
pub struct Deployer {
    pub name: String,
    pub words: [u64; 6],
    pub half: u32,
    pub active: bool, // +0x4c
}

pub mod outcome {
use super::*;
pub struct Ring<K, V>(VecDeque<(K, V)>);

pub enum Map<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(Ring<K, V>),
}

/// Stand-in for the out-of-line btree_map::Iter::next of node 115 (0x37c4200, 9 callers).
#[inline(never)]
pub fn tree_next<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}

pub enum Iter<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Ring(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Iter::Tree(it) => tree_next(it),
            Iter::Ring(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

impl<K, V> Map<K, V> {
    fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Map::Tree(tree) => Iter::Tree(tree.iter()),
            Map::Ring(ring) => Iter::Ring(ring.0.iter()),
        }
    }
}

#[repr(C)]
pub struct Outcomes {
    pub before: [u64; 40],
    pub deployers: Map<Address, Deployer>, // +0x140
}

#[repr(C)]
pub struct Found<'a> {
    pub user: Address,
    pub row: &'a Deployer,
}

pub fn deployer_by_name<'a, const SITE: u8>(name: &str, outcomes: &'a Outcomes) -> Result<Found<'a>, Error> {
    outcomes
        .deployers
        .iter()
        .find(|(_, row)| row.name == name)
        .filter(|(_, row)| row.active)
        .map(|(user, row)| Found { user: *user, row })
        .ok_or(Error::Invalid("invalid venue"))
}

#[inline(never)]
pub fn check_venue(name: &str, outcomes: &Outcomes) -> Result<Address, Error> {
    deployer_by_name::<0>(name, outcomes).map(|found| found.user)
}
}
use outcome::*;

fn main() {
    black_box(check_venue as fn(&str, &Outcomes) -> Result<Address, Error>);
    black_box(deployer_by_name::<1> as for<'a> fn(&str, &'a Outcomes) -> Result<Found<'a>, Error>);
    black_box(drop as fn(Error));
}
