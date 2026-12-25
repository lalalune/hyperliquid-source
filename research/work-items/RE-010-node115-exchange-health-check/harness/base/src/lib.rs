//! Types of a lower crate: the map with its two forms, the state of a user and the table of users. The bodies of `get`
//! and `net` are not modelled, only their signatures.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
#[derive(Clone)]
pub enum Inner<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
/// The struct around the enum matters: with a bare enum the derived clone has other stack slots.
#[derive(Clone)]
pub struct L1Map<K, V>(pub Inner<K, V>);
impl<K, V> L1Map<K, V> { pub const fn new() -> Self { L1Map(Inner::Large(BTreeMap::new())) } }
#[derive(Clone)]
pub struct Balance(pub [u64; 4]);
/// State of a user: map at +0, 24 more bytes at +0x20, which are cloned first.
#[derive(Clone)]
pub struct UserState { pub tail: [u64; 3], pub balances: L1Map<u64, Balance> }
pub static NOBODY: UserState = UserState { tail: [0; 3], balances: L1Map::new() };
pub struct Users(pub Vec<UserState>);
impl Users {
    /// 0x369a210
    #[inline(never)]
    pub fn get(&self, user: User) -> &UserState { black_box(&user); self.0.get(user.0[0] as usize).unwrap_or(&NOBODY) }
}
/// Result of the summary (0x30 bytes).
pub struct Health(pub [i64; 6]);
impl Health {
    /// 0x4215880
    #[inline(never)]
    pub fn net(self, user: &User) -> i64 { let me = black_box(self); me.0[black_box(user.0[1]) as usize] }
}
/// A reserve (0xb0 bytes). It starts with a tagged word: this niche puts the plan at offset 0 of the closure.
pub struct Reserve(pub Option<u64>, pub [u64; 20]);
impl Reserve {
    /// Stands for the insertion of the reserve in its map.
    #[inline(never)]
    pub fn store(self, token: u64) { if black_box(false) { panic!() } black_box((self, token)); }
}
impl UserState {
    /// Stands for the insertion of the row in the map of the users.
    #[inline(never)]
    pub fn store(self, user: User) { if black_box(false) { panic!() } black_box((self, user)); }
}
