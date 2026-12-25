// Book user state adapted from RE-001-node115-foundation-book-user-rows.
use family_b::{book::*, Oid};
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
#[cfg_attr(not(feature = "md"), derive(Deserialize))]
#[cfg_attr(not(feature = "md"), serde(from = "WireState<M>", bound(deserialize = "M: Market")))]
pub struct CurrentState<M: Market> {
    pub reduce: BTreeSet<Oid>,
    pub keys: VecDeque<BookOrderKey>,
    pub orders: wire::L1Map<Oid, UntriggeredOrder<M>>,
}
#[cfg(not(feature = "md"))]
impl<M: Market> From<WireState<M>> for CurrentState<M> {
    fn from(w: WireState<M>) -> Self {
        let orders = match w.current { Some(x) => x, None => w.legacy.convert(UntriggeredOrder::Trigger) };
        Self { reduce: w.reduce, keys: w.keys, orders }
    }
}
#[cfg(feature = "md")]
impl<M: Market> CurrentState<M> {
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
/// Further users of the conversion, so that the readers call it instead of opening it.
#[cfg(all(feature = "md", any(feature = "c1", feature = "c2")))]
impl<M: Market> CurrentState<M> {
    #[cfg(feature = "c1")]
    #[inline(never)]
    pub fn keep() { std::hint::black_box(Self::convert as fn(&mut WireState<M>) -> Self as *const ()); }
    #[cfg(feature = "c2")]
    #[inline(never)]
    pub fn keep_into(w: &mut WireState<M>, out: &mut std::mem::MaybeUninit<Self>) { out.write(Self::convert(w)); }
}
#[cfg(feature = "md")]
impl<'de, M: Market> Deserialize<'de> for CurrentState<M> {
    #[inline(always)]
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
