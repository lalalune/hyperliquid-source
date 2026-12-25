//! Lower crate: users, the sorted map with two forms, and the reader that the scan calls.
//! Offsets and sizes come from the node; names are descriptive.
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
impl Hash for User {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) { state.write(&self.0) }
}
/// A sorted ring for small maps, a tree for large ones.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Small(rows) => match rows.binary_search_by(|row| -> Ordering { row.0.cmp(key) }) {
                Ok(i) => rows.get(i).map(|row| &row.1),
                Err(_) => None,
            },
            L1Map::Large(tree) => tree.get(key),
        }
    }
}
/// 24-byte balance; the total comes first.
#[repr(C)]
pub struct Balance { pub total: u64, pub hold: u64, pub entry: u64 }
/// 80-byte spot state of one user.
#[repr(C)]
pub struct SpotState { pub balances: L1Map<u64, Balance>, pub rest: [u64; 6] }
impl SpotState {
    /// The key is a local of this method: it lives until the total has been read.
    #[inline]
    pub fn total(&self, token: u64) -> u64 { self.balances.get(&token).map_or(0, |x| x.total) }
}
/// Stand-in for the staking state.
pub struct Staking(pub [u64; 8]);
impl Staking {
    #[inline(never)]
    pub fn delegated_wei(&self, user: User) -> u64 {
        let u = black_box(user);
        if u.0[0] == 9 { panic!("delegated") }
        black_box(self).0[(u.0[1] & 7) as usize]
    }
}
#[repr(C)]
pub struct Chain { pub head: [u64; 30], pub staking: Staking }

/// Rows are pushed here too, so that `RawVec::grow_one` lives in this crate (build device).
#[inline(never)]
pub fn push_holder(rows: &mut Vec<(User, u64)>, row: (User, u64)) { rows.push(row) }
