//! RE-004 clean-room model of node 115 FDE 0x3d19870 (perp notional cap by first margin tier).
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub type Address = [u8; 20];

pub struct Tier {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub max_leverage: u8,
}

pub enum Book {
    Small(VecDeque<(u64, Tier)>),
    Large(BTreeMap<u64, Tier>),
}

impl Book {
    pub fn first(&self) -> Option<&Tier> {
        match self {
            Book::Small(d) => d.front().map(|(_, v)| v),
            Book::Large(m) => m.first_key_value().map(|(_, v)| v),
        }
    }
}

#[repr(C)]
pub struct Table<'a> {
    pub x: u64,
    pub y: u64,
    pub tiers: &'a Book,
    pub z: u64,
}

pub struct Asset {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub table: u32,
}

#[repr(C)]
pub struct Meta {
    pub universe: Vec<Asset>,
    pub pad: [u64; 7],
    pub dex: u64,
    pub book: Book,
}

pub const TIERS: [(u64, u64); 3] = [(25, 30_000_000_000_000), (20, 5_000_000_000_000), (10, 2_000_000_000_000)];

#[inline(never)]
pub fn is_special(a: &Address) -> bool {
    black_box(a)[0] == 1
}

impl Meta {
    #[inline(never)]
    pub fn table(&self, id: u32) -> Table<'_> {
        black_box(Table { x: id as u64, y: 0, tiers: &self.book, z: 0 })
    }

    pub fn asset(&self, asset: u64) -> Option<&Asset> {
        if asset / 10000 == self.dex {
            self.universe.get((asset % 10000) as usize)
        } else {
            None
        }
    }

    #[inline(never)]
    pub fn notional_cap(&self, user: &Option<Address>, asset: u64, n: u64) -> u64 {
        let mult = match user {
            Some(a) if is_special(a) => 3,
            _ => 1,
        };
        let info = self.asset(asset).unwrap();
        let lev = self.table(info.table).tiers.first().map(|t| t.max_leverage);
        let base = lev
            .and_then(|l| TIERS.into_iter().find(|(x, _)| l as u64 >= *x))
            .map_or(500_000_000_000, |(_, v)| v);
        base.saturating_mul(mult).saturating_mul(n)
    }
}

pub fn anchor_pn(m: &Meta, u: &Option<Address>) {
    black_box(m.notional_cap(black_box(u), black_box(7), black_box(3)));
}
