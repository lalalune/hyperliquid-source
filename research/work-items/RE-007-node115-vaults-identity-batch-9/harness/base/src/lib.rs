#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod err;
use chrono::NaiveDateTime;
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

pub type User = [u8; 20];

#[inline(never)]
pub fn may_panic() {
    if black_box(false) {
        panic!();
    }
}

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

impl<K, V> Map<K, V> {
    pub fn iter(&self) -> MapIter<'_, K, V> {
        match self {
            Self::Small(v) => MapIter::Small(v.iter()),
            Self::Large(b) => MapIter::Large(b.iter()),
        }
    }
}

pub enum MapIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => it.next(),
        }
    }
}

#[inline(never)]
pub fn pin_bt_iter<'a>(
    a: &mut btree_map::Iter<'a, u64, [u64; 3]>,
    b: &mut btree_map::Iter<'a, u64, [u64; 4]>,
) {
    black_box(a.next());
    black_box(a.next());
    black_box(b.next());
    black_box(b.next());
}

#[inline(never)]
pub fn export_iters() {
    black_box(
        <btree_map::Iter<'static, u64, [u64; 3]> as Iterator>::next
            as fn(&mut btree_map::Iter<'static, u64, [u64; 3]>) -> Option<(&'static u64, &'static [u64; 3])>,
    );
    black_box(
        <btree_map::Iter<'static, u64, [u64; 4]> as Iterator>::next
            as fn(&mut btree_map::Iter<'static, u64, [u64; 4]>) -> Option<(&'static u64, &'static [u64; 4])>,
    );
}

pub enum Relationship {
    Normal,
    Child,
    Parent(BTreeSet<User>),
}

pub struct FollowerState {
    pub unread: [u64; 6],
}

pub struct Vault {
    pub name: String,
    pub description: String,
    pub create_time: NaiveDateTime,
    pub vault_address: User,
    pub leader: User,
    pub followers: Map<User, FollowerState>,
    pub leader_commission: f64,
    pub lockup_secs: f64,
    pub relationship: Relationship,
    pub flag_b4: bool,
    pub flag_b5: bool,
    pub flag_b6: bool,
    pub flag_b7: bool,
}

#[derive(Clone, Copy)]
pub enum MarginMode {
    Zero,
    Direct,
    M2,
    M3,
    Capped(u8),
}

#[derive(Default)]
pub struct PerpAccount {
    cash: i64,
    positions: Map<u64, [u64; 5]>,
    rest: [u64; 10],
}

pub struct PerpTotals(pub i64, pub u64, pub u64, pub i64);

impl PerpAccount {
    #[inline(never)]
    pub fn totals<T>(&self, all: bool, mode: MarginMode, assets: &Vec<u64>, ctx: &T) -> PerpTotals {
        may_panic();
        black_box((self, all, mode, assets, ctx as *const T as usize));
        black_box(PerpTotals(1, 2, 3, 4))
    }
}

pub struct Spot {
    pad: [u64; 8],
    pub balances: Map<u64, [u64; 3]>,
}

impl Spot {
    #[inline(never)]
    pub fn balances_of(&self, user: User) -> &Map<u64, [u64; 3]> {
        may_panic();
        black_box((self, user));
        &self.balances
    }
}

pub struct Holdings {
    pad: [u64; 8],
    pub users: Map<u64, [u64; 4]>,
}

impl Holdings {
    #[inline(never)]
    pub fn of(&self, user: User) -> &Map<u64, [u64; 4]> {
        may_panic();
        black_box((self, user));
        &self.users
    }
}

pub fn bounded_text(text: String, max_len: usize) -> Result<String, err::L1Err> {
    if text.len() <= max_len {
        Ok(text)
    } else {
        Err(err::L1Err::TextTooLong)
    }
}
