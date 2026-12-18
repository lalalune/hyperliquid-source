// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::{trackers::Vault, User};
use std::collections::{BTreeMap, VecDeque};

// Adapted from RE-001-node115-l1map-vault-rows and RE-008-alt-oracle-hip3-template.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.array_windows().any(|[a, b]| a.0 == b.0) {
            return None;
        }
        Some(Self::from_sorted_rows(rows))
    }

    #[inline]
    fn from_sorted_rows(rows: Vec<(K, V)>) -> Self {
        if rows.len() > 64 {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
        }
    }
}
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
consumers!(vault, User, Vault);
