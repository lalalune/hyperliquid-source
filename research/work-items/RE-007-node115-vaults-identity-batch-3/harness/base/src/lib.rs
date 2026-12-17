#![forbid(unsafe_code)]
//! Boundary crate. The target reaches these callees through GOT slots
//! `0x64e6d20`, `0x64e6498` and `0x64e4ea8`, so they live outside the matched
//! crate. Their bodies are stubs and are not compared.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::panic::Location;

/// 20-byte account address.
pub type User = [u8; 20];

/// Keeps an unwinding edge in a stub.
#[inline(never)]
pub fn may_panic() {
    if black_box(false) {
        panic!()
    }
}

/// Reports a checked-arithmetic event and returns (`0x4524e40`).
#[inline(never)]
pub fn report(kind: u32, at: &'static Location<'static>) {
    may_panic();
    black_box((kind, at));
}

/// Ordered map stored as a sorted deque, or as a B-tree.
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| v.get(i))
                .map(|(_, x)| x),
            Self::Large(m) => m.get(key),
        }
    }

    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(v) => v.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(m) => m.contains_key(key),
        }
    }
}

impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Map::Small(VecDeque::new())
    }
}

/// Mode byte and cap byte of the per-position margin calculation.
#[derive(Clone, Copy)]
pub enum MarginMode {
    Zero,
    Direct,
    M2,
    M3,
    Capped(u8),
}

/// Positions of one account, followed by its cash word at +0x48.
#[derive(Default)]
pub struct PerpAccount {
    cash: i64,
    positions: Map<u64, [u64; 5]>,
    rest: [u64; 10],
}

/// The four accumulators returned by `0x3beb980`.
pub struct PerpTotals(pub i64, pub u64, pub u64, pub i64);

impl PerpAccount {
    /// `0x3beb980`. `T` is the owning context, read through the stack argument.
    #[inline(never)]
    pub fn totals<T>(&self, all: bool, mode: MarginMode, assets: &Vec<u64>, ctx: &T) -> PerpTotals {
        may_panic();
        black_box((self, all, mode, assets, ctx as *const T as usize));
        black_box(PerpTotals(1, 2, 3, 4))
    }
}

/// Extra per-account token holdings; `prices` is at +0x58.
#[repr(C)]
pub struct Holdings {
    pad: [u64; 11],
    pub prices: Map<u64, [u64; 22]>,
    pub users: Map<u64, [u64; 4]>,
}

impl Holdings {
    /// `0x369a210`.
    #[inline(never)]
    pub fn of(&self, user: &User) -> &Map<u64, [u64; 4]> {
        may_panic();
        black_box(user);
        black_box(&self.users)
    }
}
