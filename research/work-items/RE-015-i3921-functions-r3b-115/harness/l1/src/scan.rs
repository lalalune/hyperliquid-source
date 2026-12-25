//! Margin tables, amounts and the size scale. Table lookups and the available margin are stand-ins.
use crate::{Iter, L1Map, margin::*};
use std::collections::VecDeque;
use std::hint::black_box;
use std::panic::Location;

#[derive(Clone, Copy)]
pub struct Signed(pub i64);
#[derive(Clone, Copy)]
pub struct Unsigned(pub u64);

/// Stand-in for 0x4524e40.
#[inline(never)]
pub fn overflow_event(message: Option<&String>, at: &'static Location<'static>) {
    black_box((message, at));
}

impl Unsigned {
    #[inline(always)]
    pub fn signed(self) -> Signed {
        Signed(i64::try_from(self.0).unwrap())
    }
    #[inline]
    pub fn dollars(self) -> f64 {
        self.0 as f64 / 1_000_000.0
    }
}
impl Signed {
    #[inline(always)]
    pub fn dollars(self) -> f64 {
        self.0 as f64 / 1_000_000.0
    }
}

#[repr(C)]
pub struct Tier {
    pub words: [u64; 2],
    pub deduction: Unsigned,
    pub max_leverage: u8,
}

#[repr(C)]
pub struct Table<'a> {
    pub name: &'a str,
    pub tiers: &'a L1Map<u64, Tier>,
    pub word: u64,
}
impl Table<'_> {
    /// Stand-in for 0x38b54b0.
    #[inline(never)]
    pub fn maintenance(&self, notional: Unsigned) -> Unsigned {
        assert!(black_box(true));
        black_box(self as *const _ as u64);
        Unsigned(black_box(notional.0))
    }
}

pub struct Rows<I>(pub I);
impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

#[repr(C)]
pub struct Asset {
    pub words: [u64; 3],
    pub other: [u8; 5],
    pub decimals: u8,
}

#[repr(C)]
pub struct Universe {
    pub assets: Vec<Asset>,
    pub rest: [u64; 7],
    pub dex: u64,
    pub last: u64, // unread here
}

impl Universe {
    #[inline]
    pub fn asset(&self, asset: u64) -> Option<&Asset> {
        if asset / 10_000 == self.dex { self.assets.get((asset % 10_000) as usize) } else { None }
    }
}

impl Venue {
    /// Stand-in for 0x3c43150.
    #[inline(never)]
    pub fn margin_table(&self, id: u32) -> Table<'_> {
        static EMPTY: L1Map<u64, Tier> = L1Map::Small(VecDeque::new());
        assert!(black_box(true));
        Table { name: "", tiers: black_box(&EMPTY), word: black_box(id) as u64 }
    }
}
impl Account {
    /// Stand-in for 0x3beb700.
    #[inline(never)]
    pub fn available(&self, asset: Option<u64>, requirement: Requirement, oracle: &[u64; 4], venue: &Venue) -> Signed {
        if let Requirement::Capped(x) = requirement { black_box(x); }
        black_box((self as *const _, asset, oracle as *const _, venue as *const _));
        assert!(black_box(true));
        Signed(black_box(0))
    }
}

pub const POWERS: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};
impl<K, V> L1Map<K, V> {
    pub fn entries(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(self.iter())
    }
}

/// Size decimals of a listed asset. Unmangled, so that only ThinLTO inlines it, as with l1_usd.
#[unsafe(no_mangle)]
pub fn l1_decimals(venue: &Venue, asset: u64) -> u8 {
    venue.universe.asset(asset).unwrap().decimals
}
#[unsafe(no_mangle)]
pub fn l1_units(size: u64, decimals: u8) -> f64 {
    size as f64 / POWERS[decimals as usize]
}
