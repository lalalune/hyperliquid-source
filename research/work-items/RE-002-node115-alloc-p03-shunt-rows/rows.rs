// SPDX-License-Identifier: MIT
//! #115 0x2354d60: Vec<(String, L1Map<String, String>)> collected from a GenericShunt (Result collect).
//! Only the element layout and the shunt shape are fixed by the node body: the mapped iterator, the closure and
//! the error type below are layout stand-ins (the node's Map::try_fold 0x294dba0 is out of line and not compared).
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
    v.iter()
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
