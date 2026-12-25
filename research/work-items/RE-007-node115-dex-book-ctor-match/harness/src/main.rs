use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU64;
use indexmap::IndexMap;
use rustc_hash::FxBuildHasher;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> L1Map<K, V> {
    pub fn new() -> Self {
        L1Map::Small(VecDeque::new())
    }
}

// 136-byte owning level stand-in; payload fields beyond the leading Vec are unknown here.
pub struct Level {
    pub v: Vec<u64>,
    pub rest: [u64; 13],
}

pub struct Half {
    pub levels: L1Map<NonZeroU64, Level>,
}

pub struct SideMap<T>(pub [T; 2]);

pub struct FastSeqMap<K, V>(pub IndexMap<K, V, FxBuildHasher>);

pub struct CloidTracker {
    pub user_trackers: IndexMap<[u8; 20], u64>,
}

pub enum Entry<T> {
    Vacant(usize),
    Occupied(T),
}

pub struct Slab<T> {
    pub e: Vec<Entry<T>>,
    pub l: usize,
    pub n: usize,
}

pub struct BookOrders(pub Slab<[u64; 3]>);

// Real #115 repr(Rust) field declaration order of struct Book (8 fields):
// halfs, oid_to_key, cloid_tracker, bod, asset, user_states, last_trade_px, total_sz.
// Rustc lays out 8-byte-aligned fields by niche class (Vec-backed fields first, then
// L1Map fields, then NonZeroU64 last_trade_px at +0x108, then non-niche asset at +0x110
// and total_sz at +0x118) while MIR initializes fields in source declaration order.
pub struct Book {
    pub halfs: SideMap<Half>,
    pub oid_to_key: FastSeqMap<u64, usize>,
    pub cloid_tracker: CloidTracker,
    pub bod: BookOrders,
    pub asset: usize,
    pub user_states: L1Map<[u8; 20], u64>,
    pub last_trade_px: NonZeroU64,
    pub total_sz: u64,
}

pub mod b {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn book(asset: usize, last_trade_px: NonZeroU64) -> Book {
        Book {
            halfs: SideMap([
                Half { levels: L1Map::new() },
                Half { levels: L1Map::new() },
            ]),
            oid_to_key: FastSeqMap(IndexMap::with_hasher(FxBuildHasher)),
            cloid_tracker: CloidTracker {
                user_trackers: IndexMap::new(),
            },
            bod: BookOrders(Slab { e: Vec::new(), l: 0, n: 0 }),
            asset,
            user_states: L1Map::new(),
            last_trade_px,
            total_sz: 0,
        }
    }

    const _: () = assert!(size_of::<Book>() == 0x120);
    const _: () = assert!(std::mem::offset_of!(Book, oid_to_key) == 0x00);
    const _: () = assert!(std::mem::offset_of!(Book, cloid_tracker) == 0x38);
    const _: () = assert!(std::mem::offset_of!(Book, bod) == 0x80);
    const _: () = assert!(std::mem::offset_of!(Book, halfs) == 0xa8);
    const _: () = assert!(std::mem::offset_of!(Book, user_states) == 0xe8);
    const _: () = assert!(std::mem::offset_of!(Book, last_trade_px) == 0x108);
    const _: () = assert!(std::mem::offset_of!(Book, asset) == 0x110);
    const _: () = assert!(std::mem::offset_of!(Book, total_sz) == 0x118);
}

// Build devices: additional users of RandomState::new and SideMap<Half> drop in a
// separate module so ThinLTO keeps the lazy KEYS initializer and SideMap drop out of line.
pub mod c {
    use super::*;
    #[unsafe(no_mangle)] pub fn co1() -> std::collections::HashMap<u32, u64> { std::collections::HashMap::new() }
    #[unsafe(no_mangle)] pub fn co2() -> std::collections::HashMap<u64, u64> { std::collections::HashMap::new() }
    #[unsafe(no_mangle)] pub fn co3() -> std::collections::HashMap<u8, u64> { std::collections::HashMap::new() }
    #[unsafe(no_mangle)] pub fn co4() -> std::collections::HashSet<u64> { Default::default() }
    #[unsafe(no_mangle)] pub fn co5() -> std::collections::HashSet<u32> { Default::default() }
    #[unsafe(no_mangle)] pub fn ds1(s: Box<SideMap<Half>>) { drop(s) }
    #[unsafe(no_mangle)] pub fn ds2(s: Vec<SideMap<Half>>) { drop(s) }
    #[unsafe(no_mangle)] pub fn ds3(s: Option<SideMap<Half>>, t: Option<SideMap<Half>>) { drop(t); drop(s) }
}

fn main() {
    let v = std::hint::black_box(b::book(std::hint::black_box(1), NonZeroU64::new(2).unwrap()));
    drop(v);
}
