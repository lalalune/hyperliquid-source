#![forbid(unsafe_code)]
//! Types and callees of 0x2c69d40. In #115 the functions with `inline(never)` are separate functions; their bodies here only stand for them.
use base::L1Map;
use std::hint::black_box;

pub use dec::{parse_decimal, Decimal};
pub use wire::Error;
use wire::may_unwind;

/// Input that has not been checked.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Unvalidated<T>(pub T);
impl Unvalidated<String> {
    /// The empty string keeps this function out of the MIR of other crates, here and below.
    pub fn short_ref(&self) -> Result<&String, Error> {
        let _keep = String::new();
        if self.0.len() <= 100 { Ok(&self.0) } else { Err(Error::TooLong) }
    }
}
impl<K, V> Unvalidated<L1Map<K, V>> {
    pub fn at_most(self, limit: usize) -> Result<L1Map<K, V>, Error> {
        let _keep = String::new();
        if self.0.len() <= limit { Ok(self.0) } else { Err(Error::TooLong) }
    }
}

pub fn decimal(text: &str) -> Result<f64, Error> {
    let _keep = String::new();
    parse_decimal(text)?.to_f64().ok_or(Error::NotANumber)
}
/// The same without the string. LLVM merges the two functions, which decides the shape of the error path in callers.
pub fn decimal2(text: &str) -> Result<f64, Error> {
    parse_decimal(text)?.to_f64().ok_or(Error::NotANumber)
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
#[inline(never)]
pub fn asset_by_name(name: &str, meta: &PerpMeta) -> Result<usize, Error> {
    may_unwind();
    match meta.assets.iter().position(|row| row.name == name) {
        Some(index) => Ok(meta.dex * 10_000 + index),
        None => Err(Error::Text0(name.to_owned())),
    }
}

#[repr(C)]
pub struct Clearinghouse {
    pub meta: PerpMeta,
    pub rest: [u64; 0x9a],
}
#[repr(C)]
pub struct Exchange<A> {
    pub seen: std::cell::Cell<u64>,
    pub lead: [u64; 15],
    pub native: Option<u64>,
    pub mid: [u64; 0xe6],
    pub aux: A,
    pub dexes: Vec<Clearinghouse>,
}

/// Keeps generic callees out of line.
pub fn keep<T: Copy>(value: T) {
    black_box(value);
    black_box(value);
}
