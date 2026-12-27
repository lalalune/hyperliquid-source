// SPDX-License-Identifier: MIT
//! RE-004 #3908. Linux x86-64 #115 reference price view, 0x366d200.
//! Only the source tests run. The mark builder is a separate static boundary.
#![allow(dead_code)]

#[cfg(not(test))]
mod jem;
mod pdi;
mod rows;
mod quantity_preparation {
    pub mod pdi_range;
}
use risk::{OracleKind as Kind, Price, Source};
use rows::Hybrid as Map;
use std::collections::{VecDeque, btree_map, vec_deque};
use std::num::NonZeroU64 as Px;

pub type Raw = [u32; 4];
pub type Input = Map<usize, Raw>;
pub type Prices = Map<usize, Px>;

pub enum Rows<K, V> {
    Ring(vec_deque::IntoIter<(K, V)>),
    Tree(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for Rows<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(i) => i.next(),
            Self::Tree(i) => i.next(),
        }
    }
}
impl<K, V> IntoIterator for Map<K, V> {
    type Item = (K, V);
    type IntoIter = Rows<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Tree(t) => Rows::Tree(t.into_iter()),
            Self::Ring(r) => Rows::Ring(r.into_iter()),
        }
    }
}
impl<K: Ord, V> FromIterator<(K, V)> for Map<K, V> {
    #[inline]
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Map::from_rows(iter.into_iter().collect())
    }
}
#[inline(never)]
fn ring(r: &VecDeque<(usize, Px)>, k: &usize) -> Result<usize, usize> {
    r.binary_search_by(|(i, _)| i.cmp(k))
}
impl Prices {
    #[inline]
    fn get(&self, k: &usize) -> Option<&Px> {
        match self {
            Self::Ring(r) => ring(r, k).ok().and_then(|i| r.get(i)).map(|x| &x.1),
            Self::Tree(t) => t.get(k),
        }
    }
}

pub use risk::{Context, Market};
pub type Books = [u8; 512];
pub type Time = [u32; 3];

// ABI boundaries for 0x366c160 and 0x4479c90. The latter takes the two
// validated maps and returns an owned map. No captured code is linked.
#[cfg(not(test))]
unsafe extern "Rust" {
    fn marks(
        c: &Context,
        t: &Time,
        tag: &[u8; 21],
        spot: &Prices,
        ext: &Prices,
        b: &Books,
    ) -> Prices;
}
#[inline(never)]
fn checked_px(asset: usize, d: Raw, c: &Context, w: &mut Vec<String>, k: Kind) -> Option<Px> {
    risk::validate(asset, d, c, w, k)
}
#[inline(never)]
fn mark(c: &Context, t: &Time, tag: &[u8; 21], spot: &Prices, ext: &Prices, b: &Books) -> Prices {
    #[cfg(not(test))]
    unsafe {
        marks(c, t, tag, spot, ext, b)
    }
    #[cfg(test)]
    cases::marks(c, t, tag, spot, ext, b)
}
mod error {
    use super::*;
    #[cfg_attr(expanded, inline)]
    pub fn missing(asset: usize, kind: Kind, source: Source) -> String {
        format!(
            "Missing price, keeping old {} price asset={} oracle_kind={}",
            source,
            risk::Wire(pdi::PerpAsset(asset as u64).wire_id()),
            kind
        )
    }
}
use error::missing;

#[repr(C)]
pub struct Output {
    lists: [Vec<Price>; 3],
    source: Source,
    messages: Vec<String>,
}

#[unsafe(no_mangle)]
pub fn view(
    t: &Time,
    tag: &[u8; 21],
    first: Input,
    second: Input,
    source: Source,
    c: &Context,
    b: &Books,
) -> Output {
    let mut messages = Vec::new();
    let mut lists: [Vec<Price>; 3] = Default::default();
    let spot: Prices = first
        .into_iter()
        .filter_map(|(asset, d)| {
            checked_px(asset, d, c, &mut messages, Kind::Spot).map(|px| (asset, px))
        })
        .collect();
    let ext: Prices = second
        .into_iter()
        .filter_map(|(asset, d)| {
            checked_px(asset, d, c, &mut messages, Kind::ExternalPerp).map(|px| (asset, px))
        })
        .collect();
    let marks = mark(c, t, tag, &spot, &ext, b);

    // Map lookup order differs from the physical order in Owner.
    #[cfg(not(expanded))]
    (0..c.markets.len()).for_each(|i| {
        let asset = c.dex * 10_000 + i;
        [
            (Kind::Spot, &spot),
            (Kind::ExternalPerp, &ext),
            (Kind::Mark, &marks),
        ]
        .into_iter()
        .for_each(|(kind, prices)| {
            if let Some(&px) = prices.get(&asset) {
                lists[kind as usize].push(Price {
                    asset: asset as u64,
                    multiplier: px.get() as i64,
                })
            } else if kind != Kind::ExternalPerp && !c.suppressed.contains(&asset) {
                messages.push(missing(asset, kind, source))
            }
        });
    });

    // Independent spelling retained for the two SpecFromIter builds.
    #[cfg(expanded)]
    for i in 0..c.markets.len() {
        let asset = c.dex * 10_000 + i;
        if let Some(&px) = spot.get(&asset) {
            lists[0].push(Price {
                asset: asset as u64,
                multiplier: px.get() as i64,
            })
        } else if !c.suppressed.contains(&asset) {
            messages.push(missing(asset, Kind::Spot, source))
        }
        if let Some(&px) = ext.get(&asset) {
            lists[2].push(Price {
                asset: asset as u64,
                multiplier: px.get() as i64,
            })
        }
        if let Some(&px) = marks.get(&asset) {
            lists[1].push(Price {
                asset: asset as u64,
                multiplier: px.get() as i64,
            })
        } else if !c.suppressed.contains(&asset) {
            messages.push(missing(asset, Kind::Mark, source))
        }
    }
    Output {
        lists,
        source,
        messages,
    }
}

// Additional users keep reserve, dying_next and list drop out of line.
#[unsafe(no_mangle)]
pub fn reserve(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
#[unsafe(no_mangle)]
pub fn reserve_strings(v: &mut Vec<String>, n: usize) {
    v.reserve(n)
}
#[unsafe(no_mangle)]
pub fn consume(t: &mut btree_map::IntoIter<usize, Px>) -> Option<(usize, Px)> {
    t.next()
}
#[unsafe(no_mangle)]
pub fn clear(lists: [Vec<Price>; 3]) {
    drop(lists)
}

#[cfg(test)]
mod cases;
