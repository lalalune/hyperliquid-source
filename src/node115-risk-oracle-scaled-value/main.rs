//! Independently authored reconstruction of one node #115 clearinghouse
//! oracle helper (Linux x86-64 `hl-node` #115,
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//!
//! Units: not established. The function multiplies a signed 64-bit per-asset
//! value by a signed 64-bit per-asset row factor with an overflow check; the
//! names below describe only that arithmetic.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Two-representation ordered map observed throughout node #115: a ring of
/// sorted pairs, or a B-tree selected by the `i64::MIN` capacity niche.
pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> SmallMap<K, V> {
    #[inline]
    fn get_with(
        &self,
        k: &K,
        search: fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>,
    ) -> Option<&V> {
        match self {
            SmallMap::Small(ring) => search(ring, k)
                .ok()
                .and_then(|idx| ring.get(idx))
                .map(|(_, v)| v),
            SmallMap::Large(tree) => tree.get(k),
        }
    }
}

/// 96-byte per-asset row; only the signed factor at `+0x20` is read.
#[repr(C)]
pub struct AssetRow {
    pub f00: [u64; 4],
    pub factor: i64,
    pub f28: [u64; 7],
}

/// Owner prefix: per-asset value map at `+0xf0`, row vector at `+0x148`.
#[repr(C)]
pub struct ValueBook {
    pub head: [u8; 0xf0],
    pub values: SmallMap<u64, i64>,
    pub mid: [u8; 0x148 - 0x110],
    pub rows: Vec<AssetRow>,
}

/// Sorted ring search over 16-byte `(asset, value)` pairs (node #115
/// `0x45547e0`). Kept out of line; it only reads memory.
#[inline(never)]
fn value_ring_search(ring: &VecDeque<(u64, i64)>, k: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|(key, _)| key.cmp(k))
}

impl ValueBook {
    #[inline]
    fn value(&self, asset: u64) -> Option<&i64> {
        self.values.get_with(&asset, value_ring_search)
    }
}

/// Node #115 `0x4485840..0x448599f` (351 B). The row index is the asset id
/// modulo 10 000 (bounds-checked, `l1/src/clearinghouse/oracle/oracle.rs:433`).
/// A missing value reads as zero. `None` when the row factor is negative or
/// the signed product overflows `i64`.
#[inline(never)]
pub fn scaled_value(book: &ValueBook, asset: u64) -> Option<i64> {
    let factor = book.rows[(asset % 10_000) as usize].factor;
    let value = book.value(asset).copied().unwrap_or(0);
    if factor < 0 {
        return None;
    }
    value.checked_mul(factor)
}

fn main() {
    black_box(scaled_value as fn(&ValueBook, u64) -> Option<i64>);
}
