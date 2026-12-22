#![allow(dead_code)]
#[path = "../RE-004-i3908-b5-prices-at-precision/harness/l1/src/err.rs"]
mod err;
#[path = "../RE-004-i3908-b5-prices-at-precision/harness/l1/src/meta.rs"]
mod meta;
use err::L1Err;
use meta::PerpMeta;
use std::num::NonZeroU64;

#[repr(C)]
pub struct Quote<'a> {
    pub meta: &'a PerpMeta,
    pub decimal: [u32; 4],
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn scaled(raw: &[u32; 4], kind: u32, digits: u8) -> Result<u64, L1Err>;
}

fn parse(meta: &PerpMeta, asset: usize, raw: [u32; 4]) -> Result<NonZeroU64, L1Err> {
    // The comparison object leaves the Rust scaler ABI as an unresolved import.
    // Tests alone supply a local arithmetic model, never a node address.
    let px = unsafe { scaled(&raw, 2, digits(meta, asset)) }.map_err(|_| L1Err::BadPxText)?;
    if px == 0 {
        return Err(L1Err::BadPxText);
    }
    NonZeroU64::new(px).ok_or(L1Err::BadPxText)
}

#[inline(never)]
fn record(q: &Quote, asset: usize) -> Result<(usize, NonZeroU64), L1Err> {
    Ok((asset, parse(q.meta, asset, q.decimal)?))
}

pub fn apply(q: &Quote, asset: usize) -> Result<(usize, NonZeroU64), L1Err> {
    record(q, asset)
}

fn digits(m: &PerpMeta, asset: usize) -> u8 {
    let row = (asset / 10_000 == m.pdi && asset % 10_000 < m.infos.len())
        .then(|| &m.infos[asset % 10_000])
        .unwrap();
    6 - row.sz_decimals
}

#[cfg(test)]
mod controls;
#[cfg(test)]
use controls::scaled;
