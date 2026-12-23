//! Typed input boundary for 0x420adb0. Built-in tiers are supplied by the caller.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};

pub enum Ordered<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[repr(C)]
pub struct Tier {
    pub opaque: [u64; 3],
    pub maximum: u8,
}

pub type Tiers = Ordered<u64, Tier>;

#[repr(C)]
pub struct Table {
    pub name: String,
    pub tiers: Tiers,
    pub deduction: u64,
}

#[repr(C)]
pub struct Info {
    pub opaque: [u64; 3],
    pub table: u32,
    pub mode: Mode,
}

#[repr(C)]
pub struct Meta {
    pub universe: Vec<Info>,
    pub opaque: [u64; 3],
    pub tables: Ordered<u32, Table>,
    pub pdi: usize,
    pub deduction: u64,
    // Fixture extension beyond the observed prefix.
    pub builtins: Vec<Tiers>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leverage {
    Cross(u32),
    Isolated(u32, i64),
}

#[repr(C)]
pub struct View<'a> {
    pub name: &'a str,
    pub tiers: &'a Tiers,
    pub deduction: u64,
}

#[inline(never)]
pub fn lookup(meta: &Meta, id: u32) -> View<'_> {
    if id < 50 {
        return View {
            name: "",
            tiers: &meta.builtins[id as usize],
            deduction: meta.deduction,
        };
    }
    let t = match &meta.tables {
        Ordered::Small(rows) => &rows[rows.binary_search_by_key(&id, |r| r.0).unwrap()].1,
        Ordered::Large(tree) => &tree[&id],
    };
    View {
        name: &t.name,
        tiers: &t.tiers,
        deduction: t.deduction,
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Normal,
    NoCross,
    StrictIsolated,
}
