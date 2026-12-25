//! Lower crate: users, the sorted map with two forms, and the readers that both scans call.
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
impl<K: Ord + Copy, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, key: K) -> Option<&V> {
        match self {
            L1Map::Small(rows) => match rows.binary_search_by(|row| -> Ordering { row.0.cmp(&key) }) { Ok(i) => rows.get(i).map(|row| &row.1), Err(_) => None },
            L1Map::Large(tree) => tree.get(&key),
        }
    }
}
/// 24-byte balance; the total comes first.
#[repr(C)]
pub struct Balance { pub total: u64, pub hold: u64, pub entry: u64 }
/// 80-byte spot state of one user.
#[repr(C)]
pub struct SpotState { pub balances: L1Map<u64, Balance>, pub rest: [u64; 6] }
/// Stand-in for the staking state.
pub struct Staking(pub [u64; 8]);
impl Staking {
    #[inline(never)]
    pub fn delegated_wei(&self, user: User) -> u64 { let u = black_box(user); if u.0[0] == 9 { panic!("delegated") } black_box(self).0[(u.0[1] & 7) as usize] }
}
#[repr(C)]
pub struct Chain { pub head: [u64; 30], pub staking: Staking }

/// 12-byte time value.
#[derive(Clone, Copy)]
pub struct Time(pub [u32; 3]);
/// 120-byte perp state of one user. The atomic word makes it a type with interior mutability, as the node code requires.
#[repr(C)]
pub struct PerpState { pub legs: Vec<u64>, pub head: [u64; 5], pub stamp: std::sync::atomic::AtomicU64, pub positions: [u64; 6] }
/// 80-byte result of the reader.
#[repr(C)]
pub struct Row { pub legs: Vec<[u64; 9]>, pub total: u64, pub entry: Option<[u64; 5]> }
/// Rows are pushed here too, so that `RawVec::grow_one` lives in this crate (build device).
#[inline(never)]
pub fn push_holder(rows: &mut Vec<(User, u64)>, row: (User, u64)) { rows.push(row) }
#[inline(never)]
pub fn push_row(rows: &mut Vec<(User, Row)>, row: (User, Row)) { rows.push(row) }
