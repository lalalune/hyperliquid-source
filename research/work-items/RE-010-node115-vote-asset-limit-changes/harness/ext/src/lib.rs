#![forbid(unsafe_code)]
//! Types of two functions called by the vote_global executors of node #115. Names are descriptive; numbers and offsets are observed.
use base::L1Map;
use std::hint::black_box;

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Text0(String) = 0,
    Text1(u64, String),
    Text2(String, u64),
    Text3(String, String),
    Text4(u64, u64, String),
    Text5(String, u32, String),
    Text6(u64, String, String),
    Text7(String, String, String),
    LeverageTooHigh = 0x46,
    OnlyIsolated = 0x47,
    OtherMode = 0x48,
    CrossMargin = 0x49,
    IsolatedMargin = 0x4a,
    TableMargin(String) = 0x52,
    TierLeverage(u32) = 0x53,
    UnknownAsset(u64) = 0x64,
    BadSize = 0xad,
    NotANumber = 0xaf,
    ReservedToken = 0xfa,
    OutOfRange = 0x154,
    Inconsistent = 0x155,
    NoDex = 0x156,
    TooLong = 0x158,
    Nested(Nested) = 416,
    Wide([u128; 6]) = 417,
}

#[derive(Debug)]
pub struct Nested(pub Box<u64>);
impl Drop for Nested {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

#[repr(C)]
pub struct AssetRow {
    pub name: String,
    pub table: u32,
    pub only_isolated: u8,
    pub decimals: u8,
    pub rest: [u8; 2],
}
#[repr(C)]
pub struct PerpMeta {
    pub assets: Vec<AssetRow>,
    pub tables: L1Map<u64, u64>,
    pub other: [u64; 3],
    pub dex: usize,
    pub tail: u64,
}
#[repr(C)]
pub struct Tier {
    pub lead: [u64; 2],
    pub deduction: u64,
    pub leverage: u8,
}
#[repr(C)]
pub struct Table<'a> {
    pub name: &'a str,
    pub tiers: &'a L1Map<u64, Tier>,
    pub other: u64,
}
static TIERS: std::sync::OnceLock<L1Map<u64, Tier>> = std::sync::OnceLock::new();
impl PerpMeta {
    /// Stand-in for the matched function at 0x3c43150.
    #[inline(never)]
    pub fn table(&self, id: u32) -> Table<'_> {
        Table { name: &self.assets[0].name, tiers: TIERS.get_or_init(L1Map::default), other: black_box(id as u64) }
    }
}
impl Table<'_> {
    /// The leverage of the first tier. The empty string keeps this function out of the MIR of other crates.
    pub fn max_leverage(&self) -> u8 {
        let _keep = String::new();
        self.tiers.first_key_value().map_or(3, |(_, tier)| tier.leverage)
    }
}

/// Keeps generic callees out of line.
pub fn keep<T: Copy>(value: T) {
    black_box(value);
    black_box(value);
}
