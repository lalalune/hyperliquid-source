// SPDX-License-Identifier: MIT
//! Derived from RE-002-node115-alloc-p03-shunt-rows/rows.rs.
//! ABI probe for node #115 at 0x5b70fb0. Only the collector and three
//! library helpers are compared. Src, E and the conversion are stand-ins.
use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub enum E {
    Empty(String),
    Bad(u64, String),
}
pub struct Src {
    pub name: String,
    pub rows: Vec<(String, String)>,
}
#[no_mangle]
pub fn collect_rows(v: &[Src]) -> Result<Vec<(String, L1Map<String, String>)>, E> {
    // The two adapters preserve forward order and keep a separate fold call.
    v.iter().rev().rev()
        .map(|s| {
            if s.rows.is_empty() {
                return Err(E::Empty(s.name.clone()));
            }
            if s.rows.len() > 64 {
                return Err(E::Bad(s.rows.len() as u64, s.name.clone()));
            }
            let q: VecDeque<(String, String)> = s.rows.iter().cloned().collect();
            Ok((s.name.clone(), L1Map::Ring(q)))
        })
        .collect()
}
