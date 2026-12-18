// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::{agents::MultiSigSigners, book::*, L1Map, Oid, User};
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
consumers!(multi, User, MultiSigSigners);
consumers!(perp, User, CurrentState<SizedMarket<PerpMarket>>);
consumers!(spot, User, CurrentState<SizedMarket<SpotMarket>>);
consumers!(trigger_p, Oid, TriggerOrder<SizedMarket<PerpMarket>>);
consumers!(trigger_s, Oid, TriggerOrder<SizedMarket<SpotMarket>>);
consumers!(untrigger_p, Oid, UntriggeredOrder<SizedMarket<PerpMarket>>);
consumers!(untrigger_s, Oid, UntriggeredOrder<SizedMarket<SpotMarket>>);

pub struct SizedMarket<M>(std::marker::PhantomData<M>);
impl<M: Market> Market for SizedMarket<M> {
    type Asset = M::Asset;
    type Sz = Option<M::Sz>;
    type Px = M::Px;
}
use serde::Deserialize;
use std::collections::{BTreeSet, VecDeque};
// RE-008-alt-oracle-hip3-template map with an added consuming value conversion.
mod wire {
    use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::{
        collections::{BTreeMap, VecDeque},
        fmt,
        marker::PhantomData,
    };
    enum Store<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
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

    impl<K: Ord, V> L1Map<K, V> {
        pub fn convert<W>(self, f: impl Fn(V) -> W) -> L1Map<K, W> {
            let store = match self.store {
                Store::Small(rows) => {
                    Store::Small(rows.into_iter().map(|(k, v)| (k, f(v))).collect())
                }
                Store::Large(rows) => {
                    Store::Large(rows.into_iter().map(|(k, v)| (k, f(v))).collect())
                }
            };
            L1Map { store }
        }
    }
}
#[derive(Deserialize)]
#[serde(rename = "UserStateSerde", bound(deserialize = "M: Market"))]
pub struct WireState<M: Market> {
    #[serde(rename = "b", alias = "book_order_keys", default)]
    keys: VecDeque<BookOrderKey>,
    #[serde(rename = "r", alias = "reduce_only_oids", default)]
    reduce: BTreeSet<Oid>,
    #[serde(rename = "u", alias = "untriggered_orders", default)]
    legacy: wire::L1Map<Oid, TriggerOrder<M>>,
    #[serde(rename = "U", default)]
    current: Option<wire::L1Map<Oid, UntriggeredOrder<M>>>,
}
pub struct CurrentState<M: Market> {
    pub reduce: BTreeSet<Oid>,
    pub keys: VecDeque<BookOrderKey>,
    pub orders: wire::L1Map<Oid, UntriggeredOrder<M>>,
}
impl<M: Market> CurrentState<M> {
    #[inline(never)]
    fn convert(w: &mut WireState<M>) -> Self {
        let keys = std::mem::take(&mut w.keys);
        let reduce = std::mem::take(&mut w.reduce);
        let legacy = std::mem::take(&mut w.legacy);
        let orders = match w.current.take() {
            Some(x) => x,
            None => legacy.convert(UntriggeredOrder::Trigger),
        };
        Self {
            keys,
            reduce,
            orders,
        }
    }
}
impl<'de, M: Market> Deserialize<'de> for CurrentState<M> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use std::mem::ManuallyDrop;
        // On success convert takes both maps, the ring and the set. On failure move the error out.
        let mut x = ManuallyDrop::new(WireState::<M>::deserialize(d));
        match &mut *x {
            Ok(w) => Ok(Self::convert(w)),
            Err(_) => Err(ManuallyDrop::into_inner(x).unwrap_err()),
        }
    }
}
impl<M: Market> std::fmt::Debug for WireState<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserStateSerde")
            .field("book_count", &self.keys.len())
            .field("reduce_count", &self.reduce.len())
            .finish_non_exhaustive()
    }
}
