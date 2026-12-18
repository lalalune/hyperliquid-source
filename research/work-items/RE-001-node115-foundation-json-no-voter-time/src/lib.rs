// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
macro_rules! consumers {
    ($name:ident, $key:ty, $value:ty) => {
        pub mod $name {
            use super::*;
            pub type Row = ($key, $value);

            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }

            pub fn collect(rows: Vec<Row>) -> Option<L1Map<$key, $value>> {
                L1Map::from_unique_rows(rows)
            }
        }
    };
}
consumers!(rows, NoVoter, Time);
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Time(pub chrono::NaiveDateTime);
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub enum NoVoter {}
// Adapted from RE-008-alt-oracle-hip3-template. Check adjacent keys with a loop.
use std::collections::{BTreeMap, VecDeque};
/// `base/src/l1_map`: sorted ring up to 64 rows, tree above that.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct L1Map<K, V> {
    store: Store<K, V>,
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self {
            store: Store::Small(VecDeque::new()),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 {
        0
    } else {
        64
    };

    /// Sort rows by key and reject duplicates.
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for w in rows.windows(2) {
            if w[0].0 == w[1].0 {
                return None;
            }
        }
        Some(Self::from_sorted_rows(rows))
    }

    fn from_sorted_rows(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::RING_ROWS {
            Self {
                store: Store::Large(rows.into_iter().collect()),
            }
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self {
                store: Store::Small(ring),
            }
        }
    }
}
