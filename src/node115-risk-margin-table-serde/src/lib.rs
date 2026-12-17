// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Independent clean-room Rust reconstruction of node #115 `risk`
//! `MarginTierSerde` and `MarginTable` serde serialization/deserialization
//! (MessagePack `rmp-serde` + JSON `serde_json`), targeting Linux x86-64
//! `hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::num::NonZeroU8;

/// Wire/serialized representation of a single margin tier row.
///
/// `Cell<u64>` preserves the observed late-load semantics (non-hoisted field
/// reads across `rmp::encode::write_str` calls) without `unsafe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarginTierSerde {
    pub lower_bound: Cell<u64>,
    pub max_leverage: NonZeroU8,
    pub maintenance_deduction: Cell<u64>,
}

/// Wire/serialized representation of a margin table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarginTableSerde {
    pub description: String,
    pub margin_tiers: Vec<MarginTierSerde>,
    #[serde(default)]
    pub collateral_token: u64,
}

/// Hybrid small-`VecDeque` / large-`BTreeMap` ordered map (`L1Map`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1MapIntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for L1MapIntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next(),
            Self::Large(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(it) => it.size_hint(),
            Self::Large(it) => it.size_hint(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = L1MapIntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Small(v) => L1MapIntoIter::Small(v.into_iter()),
            Self::Large(m) => L1MapIntoIter::Large(m.into_iter()),
        }
    }
}

/// In-memory margin tier entry stored in `MarginTable::tiers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarginTier {
    pub upper_bound: Option<u64>,
    pub maintenance_deduction: u64,
    pub max_leverage: NonZeroU8,
}

/// In-memory margin table serialized/deserialized through `MarginTableSerde`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "MarginTableSerde", into = "MarginTableSerde")]
pub struct MarginTable {
    pub description: String,
    pub tiers: L1Map<u64, MarginTier>,
    pub collateral_token: u64,
}

impl From<MarginTable> for MarginTableSerde {
    fn from(t: MarginTable) -> Self {
        let margin_tiers = t
            .tiers
            .into_iter()
            .map(|(lower_bound, tier)| MarginTierSerde {
                lower_bound: Cell::new(lower_bound),
                max_leverage: tier.max_leverage,
                maintenance_deduction: Cell::new(tier.maintenance_deduction),
            })
            .collect();
        Self {
            description: t.description,
            margin_tiers,
            collateral_token: t.collateral_token,
        }
    }
}

impl From<MarginTableSerde> for MarginTable {
    #[inline(never)]
    fn from(s: MarginTableSerde) -> Self {
        let mut v = VecDeque::with_capacity(s.margin_tiers.len());
        let tiers = &s.margin_tiers;
        for (idx, tier) in tiers.iter().enumerate() {
            let upper_bound = tiers.get(idx + 1).map(|next| next.lower_bound.get());
            v.push_back((
                tier.lower_bound.get(),
                MarginTier {
                    upper_bound,
                    maintenance_deduction: tier.maintenance_deduction.get(),
                    max_leverage: tier.max_leverage,
                },
            ));
        }
        Self {
            description: s.description,
            tiers: L1Map::Small(v),
            collateral_token: s.collateral_token,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn margin_table_roundtrip_rmp_and_json() {
        let mut tiers = VecDeque::new();
        tiers.push_back((
            0,
            MarginTier {
                upper_bound: Some(50_000),
                maintenance_deduction: 0,
                max_leverage: NonZeroU8::new(50).unwrap(),
            },
        ));
        tiers.push_back((
            50_000,
            MarginTier {
                upper_bound: None,
                maintenance_deduction: 500,
                max_leverage: NonZeroU8::new(25).unwrap(),
            },
        ));
        let tbl = MarginTable {
            description: "btc-tiers".to_string(),
            tiers: L1Map::Small(tiers),
            collateral_token: 0,
        };
        let rmp_named = rmp_serde::to_vec_named(&tbl).expect("rmp named");
        let back_rmp: MarginTable = rmp_serde::from_slice(&rmp_named).expect("rmp decode");
        assert_eq!(back_rmp, tbl);

        let rmp_pos = rmp_serde::to_vec(&tbl).expect("rmp pos");
        let back_pos: MarginTable = rmp_serde::from_slice(&rmp_pos).expect("rmp pos decode");
        assert_eq!(back_pos, tbl);

        let json = serde_json::to_vec(&tbl).expect("json encode");
        let back_json: MarginTable = serde_json::from_slice(&json).expect("json decode");
        assert_eq!(back_json, tbl);
    }

    #[test]
    fn margin_table_rejects_scalar_u8_in_rmp() {
        let err = rmp_serde::from_slice::<MarginTable>(&[0x07]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid type"), "unexpected error: {msg}");
    }

    #[test]
    fn margin_table_tree_conversion_preserves_order() {
        let mut tree = BTreeMap::new();
        tree.insert(
            100,
            MarginTier {
                upper_bound: None,
                maintenance_deduction: 10,
                max_leverage: NonZeroU8::new(10).unwrap(),
            },
        );
        tree.insert(
            0,
            MarginTier {
                upper_bound: Some(100),
                maintenance_deduction: 0,
                max_leverage: NonZeroU8::new(20).unwrap(),
            },
        );
        let tbl = MarginTable {
            description: "tree".to_string(),
            tiers: L1Map::Large(tree),
            collateral_token: 3,
        };
        let wire = MarginTableSerde::from(tbl);
        assert_eq!(wire.margin_tiers.len(), 2);
        assert_eq!(wire.margin_tiers[0].lower_bound.get(), 0);
        assert_eq!(wire.margin_tiers[1].lower_bound.get(), 100);
        assert_eq!(wire.collateral_token, 3);
    }
}
