#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    Custom(String) = 0xf0,
    S3(String) = 0x100,
    MaxAssets = 0x155,
    UnknownPdi = 0x156,
    InvalidInputLength = 0x158,
    Last = 0x1a1,
}

#[repr(transparent)]
pub struct UnvalidatedString(pub String);

impl UnvalidatedString {
    /// Clean-room reconstruction of node #115's cross-crate ThinLTO-inlined `validate_ref`
    /// (max 100 bytes; rejects with `L1Error::InvalidInputLength` tag `0x158`).
    /// The unreachable `usize::MAX` guard exceeds rustc's cross-crate MIR-inline threshold
    /// and is dead-code-eliminated in LLVM bitcode before ThinLTO inlining, matching #115's
    /// SROA-lowered `validate_ref` sequence.
    pub fn validate_ref(&self) -> Result<&String, L1Error> {
        if self.0.len() == usize::MAX {
            eprintln!("x");
        }
        if self.0.len() > 100 {
            Err(L1Error::InvalidInputLength)
        } else {
            Ok(&self.0)
        }
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time12(pub [u8; 12]);

#[derive(Clone, Copy)]
#[repr(C)]
pub struct OracleEntry {
    pub px1: u64,
    pub px2: u64,
    pub t1: Time12,
    pub px3: u64,
    pub px4: u64,
    pub t2: Time12,
    pub px5: u64,
    pub px6: u64,
    pub t3: Time12,
}

#[derive(Clone)]
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    BTree(BTreeMap<K, V>),
}

#[repr(C)]
pub struct Hip3SchemaBox {
    pub name: String,
}

#[repr(C)]
pub struct Hip3StarState {
    pub approved: L1Map<[u8; 20], u8>,
    pub asset_map: [u8; 0x30],
}

#[repr(C)]
pub struct Hip3Inner {
    pub niche_vec: Vec<u8>,
    pub _p0: [u8; 0x408 - 0x378 - 24],
    pub ss: Option<Hip3StarState>,
    pub _p1: [u8; 0x4a0 - 0x458],
    pub schema: Box<Hip3SchemaBox>,
    pub _p1b: [u8; 0x4c8 - 0x4a8],
    pub assets_at_oi_cap: BTreeSet<usize>,
    pub _p2: [u8; 0x510 - 0x4e0],
}

pub enum MainOrHip3 {
    Main,
    Hip3(Hip3Inner),
}

#[repr(C)]
pub struct Ch {
    pub _p_pre: [u8; 0x10],
    pub n_assets: usize,
    pub _p0: [u8; 0x148 - 0x18],
    pub oracles: Oracles,
    pub _p1: [u8; 0x378 - 0x160],
    pub meta: MainOrHip3,
}

#[repr(C)]
pub struct Book {
    pub s: Vec<String>,
    pub d: Box<dyn std::any::Any>,
    pub c: Vec<Vec<u64>>,
    pub _pad: [u8; 0x120 - 0x40],
}

pub struct PerpDex {
    pub books: Vec<Book>,
}

#[repr(C)]
pub struct RegArg {
    pub coin: UnvalidatedString,
    pub s2: String,
    pub tail_lo: u32,
    pub only_isolated: bool,
    pub _pad: [u8; 3],
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MarginPolicy {
    AllowCross = 0,
    OnlyIsolatedA = 1,
    OnlyIsolatedB = 2,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Chain {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
}

#[repr(C)]
pub struct ValidateCtx {
    pub margin_policy: MarginPolicy,
    pub chain: Chain,
}

pub struct Oracles(pub Vec<OracleEntry>);

impl Oracles {
    pub fn push_checked(&mut self, idx: usize, e: OracleEntry) {
        assert_eq!(idx, self.0.len());
        self.0.push(e);
    }
}

#[inline(never)]
pub fn grow_oracles(v: &mut Vec<OracleEntry>, e: OracleEntry) {
    v.push(e);
}

#[inline(never)]
pub fn grow_books(v: &mut Vec<Book>, b: Book) {
    v.push(b);
}

#[inline(never)]
pub fn lookup_star_asset(suffix: &str, main_ch: &Ch) -> Result<u64, L1Error> {
    if std::hint::black_box((suffix.len(), main_ch as *const _ as usize)).0 == 3 {
        return Err(L1Error::Small(1, 2));
    }
    if suffix.len() == 7 {
        panic!();
    }
    Ok(suffix.len() as u64)
}

#[repr(C)]
pub struct CloneSrc<'a> {
    pub s: &'a str,
    pub map: &'a L1Map<usize, u64>,
    pub tail: u64,
}

#[repr(C)]
pub struct CloneOut {
    pub name: String,
    pub map: L1Map<usize, u64>,
    pub tail: u64,
}
