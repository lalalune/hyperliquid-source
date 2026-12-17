//! Active outcome deployer check (#115 0x420e470..0x420e75d).
use std::collections::{BTreeMap, VecDeque};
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
    /// Makes the size 0x70 and the tag of `Ok` 0x1a2.
    Last([u16; 3], [u64; 13]) = 0x1a1,
}

pub struct Deployer {
    words: [u64; 9],
    half: u32,
    active: bool, // +0x4c
}

/// Sorted ring with the search kept as a call (0x4554ae0 in the target).
pub struct Ring<K, V>(VecDeque<(K, V)>);

impl<K: Ord, V> Ring<K, V> {
    #[inline(never)]
    fn search(&self, key: &K) -> Result<usize, usize> {
        black_box(key);
        self.0.binary_search_by(|row| row.0.cmp(key))
    }

    fn get(&self, key: &K) -> Option<&V> {
        let at = self.search(key).ok()?;
        self.0.get(at).map(|row| &row.1)
    }
}

pub enum Map<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(Ring<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    fn get(&self, key: &K) -> Option<&V> {
        match self {
            Map::Tree(tree) => tree.get(key),
            Map::Ring(ring) => ring.get(key),
        }
    }
}

#[repr(C)]
pub struct Outcomes {
    before: [u64; 40],
    deployers: Map<Address, Deployer>, // +0x140
}

/// The four bytes after the address are a stand-in; see the README.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Found<'a> {
    user: Address,
    next: [u8; 4],
    row: &'a Deployer,
}

fn active_deployer<'a>(user: &Address, outcomes: &'a Outcomes) -> Result<Found<'a>, Error> {
    let key = *user;
    let (found, row) = outcomes
        .deployers
        .get(&key)
        .map(|row| (Found { user: *user, next: row.half.to_le_bytes(), row }, row))
        .ok_or(Error::Invalid("not an outcome deployer"))?;
    if row.active { Some(()) } else { None }.ok_or(Error::Invalid("not an active outcome deployer"))?;
    Ok(found)
}

#[inline(never)]
pub fn check_outcome_deployer(user: &Address, outcomes: &Outcomes) -> Result<Address, Error> {
    active_deployer(user, outcomes).map(|found| found.user)
}

#[inline(never)]
fn search_again(map: &Map<Address, Deployer>, user: &Address) -> Result<usize, usize> {
    match map {
        Map::Ring(ring) => ring.search(user),
        Map::Tree(_) => Ok(0),
    }
}

fn main() {
    black_box(check_outcome_deployer as fn(&Address, &Outcomes) -> Result<Address, Error>);
    black_box(search_again as fn(&Map<Address, Deployer>, &Address) -> Result<usize, usize>);
    black_box(drop as fn(Error));
}
