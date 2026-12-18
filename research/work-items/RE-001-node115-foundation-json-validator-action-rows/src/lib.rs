// SPDX-License-Identifier: MIT
// Map and validator records adapted from RE-008-alt-oracle-hip3-template for derived ordering.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#![recursion_limit = "512"]
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize as De;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::marker::PhantomData;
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
        if rows.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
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

/// serde's preallocation bound: at most 1 MiB of rows.
fn cautious<T>(hint: Option<usize>) -> usize {
    std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>())
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for L1Map<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
            type Value = L1Map<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_element::<(K, V)>()? {
                    rows.push(row);
                }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_entry::<K, V>()? {
                    rows.push(row);
                }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
        }
        if d.is_human_readable() {
            d.deserialize_any(Rows(PhantomData))
        } else {
            d.deserialize_seq(Rows(PhantomData))
        }
    }
}
fn whole_bps() -> u64 {
    10_000
}
#[derive(De, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidatorProfile {
    pub node_ip: NodeIp,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub delegations_disabled: bool,
    #[serde(default = "whole_bps")]
    pub commission_bps: u64,
    pub signer: CSigner,
}
#[derive(De, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub enum CValidatorAction {
    Register {
        profile: CValidatorProfile,
        #[serde(default)]
        unjailed: bool,
        initial_wei: Unvalidated<u64>,
    },
    #[serde(rename_all = "snake_case")]
    ChangeProfile {
        node_ip: Option<NodeIp>,
        name: Option<String>,
        description: Option<String>,
        #[serde(default)]
        unjailed: bool,
        disable_delegations: Option<bool>,
        commission_bps: Option<Unvalidated<u64>>,
        signer: Option<H160>,
    },
    Unregister,
}
use alt_state_decode::*;
pub mod ordered {
    include!(env!("ORDERED_VOTES"));
}
macro_rules! consumers {
    ($name:ident, $key:ty, $value:ty) => {
        pub mod $name {
            use super::*;
            pub type Row = ($key, $value);

            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }

            pub fn collect(rows: Vec<Row>) -> Option<alt_state_decode::L1Map<$key, $value>> {
                alt_state_decode::L1Map::from_unique_rows(rows)
            }
        }
    };
}
// Adapted from RE-008-alt-state-type-decoders.
use ordered::ValidatorL1VoteAction;
#[derive(De)]
pub struct L1VoteStakes {
    pub vas: alt_state_decode::L1Map<CValidator, Wei>,
    pub qsf: f64,
}
#[derive(De)]
pub struct ActionTracker {
    pub eti: Time,
    pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>,
    pub qre: bool,
    pub sta: L1VoteStakes,
}
consumers!(votes, ValidatorL1VoteAction, ActionTracker);
