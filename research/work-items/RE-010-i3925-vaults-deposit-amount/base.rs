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
    #[inline(always)]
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

struct Positions {
    map: Map<u64, [u64; 5]>,
    total: u64,
}
impl Default for Positions {
    #[inline(always)]
    fn default() -> Self {
        Self {
            map: Map::default(),
            total: 0,
        }
    }
}
struct Time(i32, u32, u32);
impl Default for Time {
    #[inline(always)]
    fn default() -> Self {
        Self(0x00f6_401a, 0, 0)
    }
}
#[derive(Default)]
pub struct PerpAccount {
    cash: i64,
    positions: Positions,
    additional: Map<u64, u64>,
    time: Time,
    scaled: u64,
    raw: u64,
    notional: u64,
}

/// The four accumulators returned by `0x3beb980`.
pub struct PerpTotals(pub i64, pub u64, pub u64, pub i64);

impl PerpAccount {
    /// `0x3beb980`. Pass the address of the state prefix as the stack argument.
    #[inline(never)]
    pub fn totals(
        &self,
        all: bool,
        mode: MarginMode,
        assets: &Vec<u64>,
        ctx: &[u64; 12],
    ) -> PerpTotals {
        may_panic();
        black_box((self, all, mode, assets, ctx.as_ptr() as usize));
        black_box(PerpTotals(1, 2, 3, 4))
    }
}

/// Extra per-account token holdings; `prices` is at +0x58.
#[repr(C)]
pub struct Holdings {
    pub pad: [u64; 11],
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

#[inline]
pub fn sort_amounts(rows: &mut [(User, f64)]) {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn sorted_amounts(mut rows: Vec<(User, f64)>) -> Vec<(User, f64)> {
    sort_amounts(&mut rows);
    rows
}

#[inline(never)]
pub fn amount_tree(rows: Vec<(User, f64)>) -> BTreeMap<User, f64> {
    rows.into_iter().collect()
}
