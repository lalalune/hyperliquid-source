//! Types shared by the block-end caller. Names and variants are ours; sizes and tags are observed.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::mem::MaybeUninit;
unsafe extern "Rust" {
    safe fn release(value: &mut Owned);
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Clone, Copy)]
pub struct U256(pub [u64; 4]);
impl U256 {
    #[inline]
    fn overflowing_sub(self, rhs: Self) -> (Self, bool) {
        use std::arch::x86_64::_subborrow_u64;
        let mut out = [0; 4];
        let mut borrow = 0;
        for i in 0..4 {
            // SAFETY: every x86-64 processor has the instruction.
            #[allow(unused_unsafe)]
            unsafe {
                borrow = _subborrow_u64(borrow, self.0[i], rhs.0[i], &mut out[i])
            };
        }
        (U256(out), borrow != 0)
    }
    #[inline]
    fn is_zero(&self) -> bool {
        self.0.iter().all(|limb| *limb == 0)
    }
    #[inline]
    pub fn above(self, rhs: Self) -> bool {
        let (diff, borrow) = self.overflowing_sub(rhs);
        !diff.is_zero() && !borrow
    }
}

/// Value of the map at exchange +0x3ff8. Only the first word is used.
#[repr(C)]
pub struct Tally {
    pub total: u64,
    pub rest: [u64; 2],
    pub date: i32,
    pub flag: bool,
}
impl Default for Tally {
    fn default() -> Self {
        Tally { total: 0, rest: [0; 2], date: 0xf6401a, flag: false }
    }
}

#[repr(C, align(8))]
pub struct Evm(pub [u8; 0x3780 - 0x1108]);

/// The 0x48-byte generated send.
pub struct Send {
    pub context: [u8; 32],
    pub token: u64,
    pub amount: u64,
    pub user: User,
}
/// The 0x128-byte queued action.
#[repr(C)]
pub struct Queued {
    pub action: Action,
    pub user: User,
    pub context: [u8; 32],
}
/// Two representations behind one wrapper. The wrapper is needed for identity.
pub enum Map<K, V> {
    Compact(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub enum MapIter<K, V> {
    Compact(std::collections::vec_deque::IntoIter<(K, V)>),
    Tree(std::collections::btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for MapIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            MapIter::Compact(rows) => rows.next(),
            MapIter::Tree(rows) => rows.next(),
        }
    }
}
impl<K, V> IntoIterator for Map<K, V> {
    type Item = (K, V);
    type IntoIter = MapIter<K, V>;
    #[inline]
    fn into_iter(self) -> MapIter<K, V> {
        match self {
            Map::Compact(rows) => MapIter::Compact(rows.into_iter()),
            Map::Tree(rows) => MapIter::Tree(rows.into_iter()),
        }
    }
}
pub struct Table<K, V>(pub Map<K, V>);
impl<K, V> IntoIterator for Table<K, V> {
    type Item = (K, V);
    type IntoIter = MapIter<K, V>;
    #[inline]
    fn into_iter(self) -> MapIter<K, V> {
        self.0.into_iter()
    }
}
pub type Deltas = Table<User, u64>;
pub struct Collected {
    pub sends: Vec<Send>,
    pub queued: Vec<Queued>,
    pub deltas: Deltas,
}

/// Tags 0..3 of the 40-byte settlement result.
pub type Settled = Result<Option<Option<U256>>, ()>;

pub struct Owned(pub u64);
impl Drop for Owned {
    fn drop(&mut self) {
        release(self)
    }
}

#[repr(u16)]
pub enum ActionError {
    Payload(Owned) = 0,
    Pair(Owned, Owned) = 1,
    Text(String) = 2,
    List(Vec<Owned>) = 3,
    Triple(Owned, Owned, String) = 4,
    Opaque([MaybeUninit<u128>; 6]) = 417,
}
#[repr(u8)]
pub enum Success {
    A0([MaybeUninit<u128>; 7]) = 0,
    A1(u64) = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    A5 = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    A14 = 14,
}
pub type Reply = Result<Success, ActionError>;

pub struct Transfer {
    pub user: User,
    pub token: u64,
    pub amount: u64,
}

/// 240 bytes. Only the generated send 0xbf is constructed here.
#[repr(C, u64)]
pub enum Action {
    Text(String) = 0,
    Pair(Owned, Owned) = 1,
    List(Vec<Owned>) = 2,
    Strings(Vec<String>) = 3,
    Wide([u64; 29]) = 4,
    SystemSend(Transfer) = 0xbf,
    Last(Vec<Owned>) = 0xe1,
}

#[repr(u8)]
pub enum Converted {
    A0([u64; 4]) = 0,
    A1(Owned) = 1,
    Unit = 14,
    Failed(String) = 15,
}
pub struct Handled {
    pub user: User,
    pub action: Action,
    pub reply: Converted,
}

/// Instantiates the shared vector growth helper in this crate.
pub fn queue(rows: &mut Vec<Handled>, row: Handled) {
    rows.push(row);
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Send>() == 0x48);
    assert!(offset_of!(Send, token) == 0x20);
    assert!(offset_of!(Send, user) == 0x30);
    assert!(size_of::<Queued>() == 0x128);
    assert!(offset_of!(Queued, user) == 0xf0);
    assert!(offset_of!(Queued, context) == 0x104);
    assert!(size_of::<Collected>() == 0x50);
    assert!(offset_of!(Collected, queued) == 0x18);
    assert!(offset_of!(Collected, deltas) == 0x30);
    assert!(size_of::<Settled>() == 40);
    assert!(size_of::<Action>() == 0xf0);
    assert!(size_of::<Handled>() == 0x130);
    assert!(size_of::<Tally>() == 32);
};
