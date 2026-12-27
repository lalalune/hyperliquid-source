#![allow(dead_code)]
//! Layout and callee stand-ins for the node #115 `create_perp_dex` (`0x4469de0`)
//! clean-room reconstruction probe.
//!
//! Only the types, field layouts, and out-of-line callee signatures referenced by
//! `probe/create_perp_dex.rs` are modeled here. Stand-in callees exist solely so
//! `rustc 1.95.0` compiles `create_perp_dex` into a relocatable `.rcgu.o` object
//! with the exact ABI and relocation slots of node #115; compiled probe objects
//! are never linked or executed.

use std::collections::{btree_map, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box as bb;

/// Minimal FFI symbol shim for `tikv-jemallocator` (`_rjem_malloc`, `_rjem_mallocx`,
/// `_rjem_sdallocx`).
///
/// Declaring these `extern "C"` allocator symbols lets `rustc +1.95.0` emit the
/// exact `_rjem_malloc` and `_rjem_sdallocx` GOT calls offline on both Linux x86-64
/// and macOS arm64 cross-compile hosts without invoking a cross-C compiler. The
/// compiled object is analyzed statically and never linked or executed.
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size {
            0
        } else {
            align.trailing_zeros() as i32
        }
    }

    pub struct Jemalloc;

    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            match flags(l.align(), l.size()) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
    }
}

/// Layout stand-in for `L1Error` (112 bytes, `#[repr(u16)]` discriminants matching #115).
#[derive(Debug)]
#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    V2(Vec<u64>, String) = 0x50,
    MainnetDisallowed = 0x91,
    Custom(String) = 0xf0,
    InvalidToken = 0xfa,
    NonZeroCollateral = 0x101,
    UnknownPdi = 0x156,
    NameTooLong = 0x158,
    PdiMismatch = 0x194,
    Last = 0x1a1,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Token(pub usize);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Chain {
    A = 0,
    B = 1,
    C = 2,
    Mainnet = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SubAction {
    A0 = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    A5 = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    OracleUpdater = 9,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DexNameError {
    Length = 0,
    Canonical = 1,
    LowerCase = 2,
}

#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

pub enum L1Entry<'a, K, V> {
    Vacant(L1Vacant<'a, K, V>),
    Occupied(L1Occupied<'a, K, V>),
}

pub enum L1Vacant<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum L1Occupied<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

pub enum L1Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => it.next(),
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn new() -> Self {
        Self::Small(VecDeque::new())
    }

    #[inline(always)]
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        match self {
            Self::Small(q) => L1Iter::Small(q.iter()),
            Self::Large(m) => L1Iter::Large(m.iter()),
        }
    }

    #[inline(never)]
    pub fn entry(&mut self, key: K) -> L1Entry<'_, K, V> {
        if bb(false) {
            panic!();
        }
        match self {
            Self::Small(q) => L1Entry::Vacant(L1Vacant::Small {
                map: q,
                idx: 0,
                key,
            }),
            Self::Large(m) => match m.entry(key) {
                btree_map::Entry::Vacant(v) => L1Entry::Vacant(L1Vacant::Large(v)),
                btree_map::Entry::Occupied(o) => L1Entry::Occupied(L1Occupied::Large(o)),
            },
        }
    }
}

impl<'a, K: Ord, V: Default> L1Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V {
        if bb(false) {
            panic!();
        }
        match self {
            Self::Vacant(L1Vacant::Small { map, idx, key }) => {
                map.insert(idx, (key, V::default()));
                &mut map[idx].1
            }
            Self::Vacant(L1Vacant::Large(v)) => v.insert(V::default()),
            Self::Occupied(L1Occupied::Small { map, idx }) => &mut map[idx].1,
            Self::Occupied(L1Occupied::Large(o)) => o.into_mut(),
        }
    }
}

/// Layout stand-in for `Clearinghouse` (0x510 bytes, non-trivial drop).
pub struct Ch {
    pub a: Vec<String>,
    pub b: Box<dyn std::any::Any>,
    pub c: Vec<Vec<u64>>,
    pub _pad: [u8; 0x510 - 0x40],
}

/// Layout stand-in for `FundingTracker` (0x170 bytes, initialized via `funding_new`).
pub struct FundingTracker {
    pub raw: [u64; 0x170 / 8],
}

/// Layout stand-in for `PerpDex` (0x200 bytes).
#[repr(C)]
pub struct Pd {
    pub assets: Vec<u64>,
    pub funding: FundingTracker,
    pub v2: Vec<u64>,
    pub m1: L1Map<u64, u64>,
    pub m2: L1Map<u64, u64>,
    pub m3: L1Map<u64, u64>,
}

impl Pd {
    #[inline(always)]
    pub fn new_empty() -> Self {
        Self {
            assets: Vec::new(),
            funding: funding_new(),
            v2: Vec::new(),
            m1: L1Map::new(),
            m2: L1Map::new(),
            m3: L1Map::new(),
        }
    }
}

pub struct NewCh {
    pub pd: Pd,
    pub ch: Ch,
}

pub struct Pds {
    pub v: Vec<Pd>,
}

pub struct Chs {
    pub v: Vec<Ch>,
}

pub struct Reg<'a> {
    pub pds: &'a mut Pds,
    pub chs: &'a mut Chs,
}

pub enum SlotInner {
    New(Box<NewCh>),
    Existing(usize),
}

pub struct Slot<'a> {
    pub reg: &'a mut Reg<'a>,
    pub inner: SlotInner,
}

#[repr(C)]
pub struct SpotMeta {
    pub _p0: [u8; 0x18],
    pub tokens: Vec<u64>,
    pub _p1: [u8; 0x2e8 - 0x30],
    pub quote_tokens: L1Map<Token, u64>,
}

impl SpotMeta {
    pub fn supported_quote_tokens(&self) -> Vec<Token> {
        self.quote_tokens
            .iter()
            .filter(|&(_, v)| *v == 0)
            .map(|(&k, _)| k)
            .collect()
    }
}

#[derive(Clone, Copy)]
pub struct Ctx12(pub u32, pub u32, pub u32);

#[derive(Clone, Copy)]
pub struct Extra48(pub [u64; 6]);

#[repr(C)]
pub struct PerpSchemaInput {
    pub full_name: String,
    pub collateral_token: Token,
    pub oracle_updater: Option<User>,
    pub flag: bool,
}

pub struct CreateArgs<'a> {
    pub name: String,
    pub schema: PerpSchemaInput,
    pub extra: &'a Extra48,
    pub spot_meta: &'a SpotMeta,
    pub ctx: Ctx12,
    pub deployer: User,
    pub chain: Chain,
}

pub struct Hip3Schema {
    pub name: String,
    pub full_name: String,
    pub oi_caps: L1Map<u64, u64>,
    pub sub_deployers: L1Map<SubAction, BTreeSet<User>>,
    pub deployer: User,
    pub oracle_updater: Option<User>,
    pub fee_recipient: Option<User>,
}

#[repr(C)]
pub struct DexCreationInfo {
    pub schema: Hip3Schema,
    pub extra: Extra48,
    pub growth_or_map: Option<L1Map<u8, u8>>,
    pub other_map: L1Map<u64, u64>,
}

/// Stand-in for `#115 0x446b170` (`check_deployer`, GOT `0x64e7c58`).
#[inline(never)]
pub fn check_deployer(chs: &Chs, deployer: &User) -> Result<(), L1Error> {
    if bb((chs as *const _ as usize) ^ (deployer as *const _ as usize)) == 7 {
        return Err(L1Error::Custom("x".to_string()));
    }
    if bb(false) {
        panic!();
    }
    Ok(())
}

/// Stand-in for `#115 0x446ab10` (perp DEX short-name rule, GOT `0x64e5fe8`).
#[inline(never)]
pub fn check_name_res(name: &str) -> Result<(), DexNameError> {
    if bb(name.len()) == 7 {
        Err(DexNameError::Length)
    } else {
        Ok(())
    }
}

/// Stand-in for `#115 0x446a8e0` (duplicate perp DEX name check, GOT `0x64e7d18`).
#[inline(never)]
pub fn check_dup_name(name: &str, chs: &Chs, meta: &SpotMeta) -> bool {
    if bb(name.len() ^ (chs as *const _ as usize) ^ (meta as *const _ as usize)) == 7 {
        panic!();
    }
    bb(false)
}

/// Stand-in for `#115 0x447edf0` (`Clearinghouse::new`, GOT `0x64eaaa0`).
#[inline(never)]
pub fn ch_new(
    ctx: &Ctx12,
    pdi: usize,
    collateral: Token,
    meta: &SpotMeta,
    info: DexCreationInfo,
) -> Ch {
    bb((ctx, pdi, collateral, meta, &info));
    if bb(false) {
        panic!();
    }
    drop(info);
    Ch {
        a: Vec::new(),
        b: Box::new(0u8),
        c: Vec::new(),
        _pad: [0; 0x510 - 0x40],
    }
}

/// Stand-in for `#115 0x44d9510` (`FundingTracker::new`, GOT `0x64eaaa8`).
#[inline(never)]
pub fn funding_new() -> FundingTracker {
    if bb(false) {
        panic!();
    }
    FundingTracker {
        raw: [0; 0x170 / 8],
    }
}

pub fn check_len<T: AsRef<[u8]>, E, F: FnOnce() -> E>(
    value: T,
    max: usize,
    err: F,
) -> Result<T, E> {
    if value.as_ref().len() > max {
        return Err(err());
    }
    Ok(value)
}
