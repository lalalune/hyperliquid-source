#![forbid(unsafe_code)]
//! Functions that need a single codegen unit: small maps, kept as a deque or a tree.

pub mod fast;
pub mod time;

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub enum SmallMap<K, V> {
    Few(VecDeque<(K, V)>),
    Many(BTreeMap<K, V>),
}

impl<K, V> SmallMap<K, V> {
    fn len(&self) -> usize {
        match self {
            SmallMap::Few(rows) => rows.len(),
            SmallMap::Many(rows) => rows.len(),
        }
    }
}

/// Target 0x59450b0 (171 B) is the drop glue of this type.
#[repr(C)]
pub struct Keyed {
    pub key: u64,
    pub rows: SmallMap<u64, [u64; 3]>,
}

#[inline(never)]
pub fn drop_tree_aux(rows: BTreeMap<u64, [u64; 3]>) -> u64 {
    rows.into_iter().map(|(key, row)| key ^ row[0]).fold(0, |sum, word| sum ^ word)
}

/// Error enum size and Ok tag as observed (0x70 B, 0x1a2).
#[repr(u16)]
pub enum Status {
    Pad([u128; 6]) = 1,
    Text(String) = 0,
    TooMany = 0x158,
    Last = 0x1a1,
}

/// Row of 0x98 B with owned parts.
pub struct Template {
    pub names: [String; 5],
    pub other: Box<dyn std::any::Any>,
    pub words: [u64; 2],
}

/// Target 0x4525a80 (226 B).
#[inline(never)]
pub fn bounded_4525a80(rows: Vec<Template>) -> Result<Vec<Template>, Status> {
    if rows.len() > 10 { Err(Status::TooMany) } else { Ok(rows) }
}

#[inline(never)]
pub fn drop_template_aux(rows: [Template; 2]) {
    drop(rows);
}

/// Target 0x4525870 (525 B).
#[inline(never)]
pub fn bounded_4525870(rows: SmallMap<String, u64>) -> Result<SmallMap<String, u64>, Status> {
    if rows.len() > 100 { Err(Status::TooMany) } else { Ok(rows) }
}

#[inline(never)]
pub fn drop_names_aux(rows: BTreeMap<String, u64>) {
    drop(rows);
}

#[inline(never)]
pub fn anchor_all() {
    black_box(Box::new(Keyed { key: 0, rows: SmallMap::Many(BTreeMap::new()) }) as Box<dyn std::any::Any>);
    black_box(drop_tree_aux as fn(BTreeMap<u64, [u64; 3]>) -> u64);
    black_box(bounded_4525870 as fn(SmallMap<String, u64>) -> Result<SmallMap<String, u64>, Status>);
    black_box(bounded_4525a80 as fn(Vec<Template>) -> Result<Vec<Template>, Status>);
    black_box(drop_template_aux as fn([Template; 2]));
    black_box(drop_names_aux as fn(BTreeMap<String, u64>));
}
