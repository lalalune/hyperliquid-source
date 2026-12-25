//! Lower crate: the state and its readers. Offsets and sizes come from the node; names are descriptive.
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
pub enum L1Map<K, V> { Tree(BTreeMap<K, V>), Ring(VecDeque<(K, V)>) }
impl<K: Ord + Copy, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, key: K) -> Option<&V> {
        match self {
            L1Map::Ring(rows) => match rows.binary_search_by(|row| -> Ordering { row.0.cmp(&key) }) { Ok(i) => Some(&rows[i].1), Err(_) => None },
            L1Map::Tree(tree) => tree.get(&key),
        }
    }
    #[inline]
    pub fn has_a(&self, k: &K) -> bool {
        let key = *k;
        match self { L1Map::Ring(rows) => rows.binary_search_by(|row| -> Ordering { row.0.cmp(k) }).is_ok(), L1Map::Tree(tree) => tree.contains_key(&key) }
    }
    #[inline]
    pub fn has_d(&self, k: &K) -> bool {
        let key = *k;
        let found: Option<()> = match self { L1Map::Ring(rows) => rows.binary_search_by(|row| -> Ordering { row.0.cmp(k) }).ok().map(|_| ()), L1Map::Tree(tree) => tree.get(&key).map(|_| ()) };
        found.is_some()
    }
    #[inline]
    pub fn at(&self, k: &K) -> Option<usize> {
        let key = *k;
        match self { L1Map::Ring(rows) => rows.binary_search_by(|row| -> Ordering { row.0.cmp(k) }).ok(), L1Map::Tree(tree) => if tree.contains_key(&key) { Some(0) } else { None } }
    }
    #[inline]
    pub fn has_e(&self, k: &K) -> bool {
        let key = *k;
        if let L1Map::Ring(rows) = self { return match rows.binary_search_by(|row| -> Ordering { row.0.cmp(k) }) { Ok(_) => true, Err(_) => false }; }
        let L1Map::Tree(tree) = self else { unreachable!() };
        tree.contains_key(&key)
    }
}
/// 80-byte map value.
pub struct Record(pub [u64; 10]);
/// 88 bytes; the map at the start owns 32-byte rows.
pub struct Part { pub map: L1Map<u64, [u64; 3]>, pub rest: [u64; 7] }
/// 56 bytes: two variants without data and one with a string, parts and a word.
pub enum View { Off, Shared, Own { name: String, parts: Vec<Part>, total: u64 } }

#[repr(C)]
pub struct State { pub head: [u64; 18], pub dexes: [u64; 599], pub registry: [u64; 31], pub registered: L1Map<User, Record> }
impl State {
    pub fn new() -> Self { State { head: [0; 18], dexes: [0; 599], registry: [0; 31], registered: L1Map::Tree(BTreeMap::new()) } }
}
/// The state of the second collect: the same members at other offsets.
#[repr(C)]
pub struct SecondState { pub head: [u64; 18], pub dexes: [u64; 233], pub registry: [u64; 31], pub registered: L1Map<User, Record> }
impl SecondState {
    pub fn new() -> Self { SecondState { head: [0; 18], dexes: [0; 233], registry: [0; 31], registered: L1Map::Tree(BTreeMap::new()) } }
}
#[inline(never)]
pub fn view(registry: &u64, mut user: User, dexes: &u64, all: bool) -> Option<View> {
    black_box(&mut user);
    if black_box(all) { black_box((registry, dexes)); }
    if user.0[3] == 7 { return None; }
    black_box(None)
}
/// A user of the vector growth in this crate: the node calls a copy from an upstream crate.
#[inline(never)]
pub fn views(n: usize) -> Vec<(User, View)> {
    let mut v = Vec::new();
    for i in 0..n { v.push(black_box((User([i as u8; 20]), View::Off))); }
    v
}
macro_rules! x8 { ($($b:tt)*) => { $($b)* $($b)* $($b)* $($b)* $($b)* $($b)* $($b)* $($b)* } }
/// Filler that compiles to nothing: every codegen unit that calls it gets its own copy, which adds weight to the unit.
#[inline]
pub fn weight<const N: u64>(x: u64) -> u64 {
    let mut x = x;
    x8! { x8! { x8! { x8! { x8! { x ^= N; } } } } }
    x
}
/// A user of the vector growth for (user, list) rows in this crate.
#[inline(never)]
pub fn push_list(v: &mut Vec<(User, Vec<(usize, u64)>)>, row: (User, Vec<(usize, u64)>)) { v.push(row) }
