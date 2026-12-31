// SPDX-License-Identifier: MIT
//! Info view of a margin table: description and (lower bound in USD, max leverage) rows.
use super::*;
use super::l1map::L1Map;
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarginTier {
    pub upper_bound: Option<u64>,
    pub maintenance_deduction: u64,
    pub max_leverage: NonZeroU8,
}

pub struct MarginTableRef<'a> {
    pub description: &'a str,
    pub tiers: &'a L1Map<u64, MarginTier>,
}

#[derive(Debug, Serialize)]
pub struct MarginTierInfo {
    pub lower_bound: f64,
    pub max_leverage: u8,
}

#[derive(Debug, Serialize)]
pub struct MarginTableInfo {
    pub description: String,
    pub margin_tiers: Vec<MarginTierInfo>,
}

impl From<(&u64, &MarginTier)> for MarginTierInfo {
    fn from((lower_bound, tier): (&u64, &MarginTier)) -> Self {
        Self { lower_bound: *lower_bound as f64 / 1_000_000.0, max_leverage: tier.max_leverage.get() }
    }
}

impl<'a> From<MarginTableRef<'a>> for MarginTableInfo {
    #[inline(never)]
    fn from(t: MarginTableRef<'a>) -> Self {
        Self {
            description: t.description.to_string(),
            margin_tiers: t
                .tiers
                .iter()
                .map(MarginTierInfo::from)
                .collect(),
        }
    }
}

#[inline(never)]
pub fn tier_nth(m: &L1Map<u64, MarginTier>, n: usize) -> Option<(&u64, &MarginTier)> {
    m.iter().nth(n)
}

#[inline(never)]
pub fn tier_for(m: &L1Map<u64, MarginTier>, x: u64) -> Option<u8> {
    let mut out = None;
    for (lb, t) in m.iter() {
        if *lb <= x {
            out = Some(t.max_leverage.get());
        }
    }
    out
}

#[inline(never)]
pub fn tier_sum(m: &L1Map<u64, MarginTier>) -> u64 {
    m.iter().map(|(lb, t)| lb ^ t.maintenance_deduction).sum()
}

pub fn exercise(b: &[u8]) {
    let mut r = VecDeque::new();
    let tier = MarginTier { upper_bound: None, maintenance_deduction: 0, max_leverage: NonZeroU8::new(b.first().copied().unwrap_or(0) | 1).unwrap() };
    r.push_back((b.len() as u64, tier));
    let mut t = BTreeMap::new();
    t.insert(b.len() as u64, tier);
    let m = if b.len() > 2 { L1Map::Ring(r) } else { L1Map::Tree(t) };
    let d = std::str::from_utf8(b).unwrap_or("");
    black_box(tier_nth(&m, b.len()));
    black_box(tier_for(&m, b.len() as u64));
    black_box(tier_sum(&m));
    black_box(MarginTableInfo::from(MarginTableRef { description: d, tiers: &m }));
}
