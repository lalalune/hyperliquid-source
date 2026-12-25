// SPDX-License-Identifier: MIT
//! Rust type and formatter witnesses for the #115 order book. Only the
//! formatting, layout and drop paths are under comparison.
#![forbid(unsafe_code)]

use primitive_types::{H128, H160};
use serde_core::de::{Expected, Visitor};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Debug, Formatter};
use std::hash::BuildHasherDefault;
use std::hint::black_box;
use std::marker::PhantomData;
use std::num::{NonZeroI64, NonZeroU64};

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

macro_rules! visitors {
    ($($name:ident),+) => {
        pub fn visitors() -> Vec<&'static dyn Expected> {
            $(
                struct $name;
                impl<'de> Visitor<'de> for $name {
                    // Only the Visitor::expecting method occurs on this edge.
                    type Value = ();
                    fn expecting(&self, f: &mut Formatter<'_>) -> fmt::Result {
                        f.write_str(concat!("struct ", stringify!($name)))
                    }
                }
            )+
            vec![$(&$name as &dyn Expected),+]
        }
    };
}
visitors!(
    TwapState,
    OrderCore,
    Slab,
    Book,
    ScheduledCancel,
    TwapHeapKey,
    GossipPriorityGasAuction,
    UserCloidTracker,
    CloidTracker,
    UserData
);

#[derive(Debug)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}
#[derive(Debug)]
pub enum Side {
    Bid,
    Ask,
}
#[derive(Debug)]
pub enum Tpsl {
    Tp,
    Sl,
}
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Oid(pub u64);
#[derive(Debug)]
pub struct TwapId(pub u64);
#[derive(Debug)]
pub struct BookOrderKey(pub usize);
#[derive(Debug)]
pub struct LevelKey(pub NonZeroI64);
#[derive(Debug)]
pub struct PriorityRate(pub u32);
#[derive(Debug)]
pub struct PriorityKey {
    pub priority_rate: PriorityRate,
    pub oid: Oid,
}
pub mod inner {
    #[derive(Debug)]
    pub struct Time(pub chrono::NaiveDateTime);
}
#[derive(Debug)]
pub struct Time(pub inner::Time);
#[derive(Debug)]
pub struct PriorityDequeEntry {
    pub time: Time,
    pub key: PriorityKey,
}
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cloid(pub H128);
pub struct User(pub H160);
impl Debug for User {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "User({:?})", self.0.to_owned())
    }
}
#[derive(Debug)]
pub struct Decibps(pub u64);
#[derive(Debug)]
pub struct SubBuilder {
    pub builder: User,
    pub share: u64,
}
#[derive(Debug)]
pub struct OrderBuilderInfo {
    pub builder: User,
    pub fee_rate: Decibps,
    pub sub_builders: Vec<SubBuilder>,
}
#[derive(Debug)]
pub struct Relationships {
    pub children: Vec<Oid>,
    pub parent: Option<Oid>,
    pub sibling: Option<Oid>,
}
#[derive(Debug)]
pub enum OrderDescription {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    CloseForVaultWithdrawal,
    SpotDustConversion,
    BoleLiquidation,
    TwapSlice(TwapId),
    TrailingStopMarket,
}

// Market-specific formatting follows the independent RE-001-node115-market-quantity-debug probe.
mod quantities {
    use super::*;
    pub trait Market {
        const NAME: &'static str;
    }
    #[derive(Debug)]
    pub enum Spot {}
    #[derive(Debug)]
    pub enum Perp {}
    impl Market for Spot {
        const NAME: &'static str = "Spot";
    }
    impl Market for Perp {
        const NAME: &'static str = "Perp";
    }
    struct Word(NonZeroU64);
    impl fmt::Display for Word {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            fmt::Display::fmt(&self.0, f)
        }
    }
    pub struct Px<M>(pub NonZeroU64, pub PhantomData<M>);
    pub struct Sz<M>(pub u64, pub PhantomData<M>);
    impl<M: Market> Debug for Px<M> {
        #[inline(always)]
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            let name = "Px";
            write!(f, "{}({}", name, Word(self.0))?;
            write!(f, ", {}", M::NAME)?;
            f.write_str(")")
        }
    }
    impl<M: Market> Debug for Sz<M> {
        #[inline(always)]
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            let name = "Sz";
            write!(f, "{}({}", name, self.0.to_owned())?;
            write!(f, ", {}", M::NAME)?;
            f.write_str(")")
        }
    }
}
use quantities::*;
#[derive(Debug)]
pub struct OrderCore<M: Market> {
    pub timestamp: u64,
    pub sz: Option<Sz<M>>,
    pub reduce_only: bool,
    pub relationships: Relationships,
    pub description: OrderDescription,
    pub cloid: Option<Cloid>,
    pub builder: Option<OrderBuilderInfo>,
    pub side: Side,
    pub limit_px: Px<M>,
}

#[derive(Debug)]
pub struct BookOrder<M: Market> {
    pub prev_key: Option<BookOrderKey>,
    pub next_key: Option<BookOrderKey>,
    pub is_position_tpsl: bool,
    pub resting_sz: Sz<M>,
    pub orig_sz: Sz<M>,
    pub priority_rate: Option<PriorityRate>,
    pub user: User,
    pub tif: Option<Tif>,
    pub core: OrderCore<M>,
    pub oid: Oid,
}

use std::collections::{btree_map, vec_deque};
// Borrowed hybrid iterator from the MIT RE-001-node115-residual-map-debug/mapfmt.rs.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Small(r) => r.next().map(|(k, v)| (k, v)),
            Iter::Large(t) => t.next(),
        }
    }
}
impl<K: Debug, V: Debug> Debug for L1Map<K, V> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        let it = match self {
            L1Map::Small(r) => Iter::Small(r.iter()),
            L1Map::Large(t) => Iter::Large(t.iter()),
        };
        for (k, v) in it {
            map.entry(&k, &v);
        }
        map.finish()
    }
}
#[derive(Debug)]
pub struct LevelSummary<M: Market> {
    pub sz: Sz<M>,
    pub n_orders: usize,
}
#[derive(Debug)]
pub struct Level<M: Market> {
    pub first_key: Option<BookOrderKey>,
    pub last_key: Option<BookOrderKey>,
    pub priority_key_to_order_key: L1Map<PriorityKey, BookOrderKey>,
    pub priority_deque: VecDeque<PriorityDequeEntry>,
    pub zero_region_front: Option<BookOrderKey>,
    pub summary: LevelSummary<M>,
}

#[derive(Debug)]
pub struct Trigger<M: Market> {
    pub is_market: bool,
    pub trigger_px: Px<M>,
    pub tpsl: Tpsl,
}
#[derive(Debug)]
pub struct TriggerOrder<M: Market> {
    pub core: OrderCore<M>,
    pub trigger: Trigger<M>,
}
#[derive(Debug)]
pub enum Retracement<M: Market> {
    Pct(Decibps),
    Px(Px<M>),
}
mod trailing {
    use super::*;
    #[derive(Debug)]
    pub struct TrailingStopOrder<M: Market> {
        pub activation_px: Option<Px<M>>,
        pub best_px: Option<Px<M>>,
        pub core: OrderCore<M>,
        pub retracement: Retracement<M>,
    }
}
use trailing::TrailingStopOrder;
#[derive(Debug)]
pub enum UntriggeredOrder<M: Market> {
    Static(TriggerOrder<M>),
    Trailing(TrailingStopOrder<M>),
}
#[derive(Debug)]
pub struct UserState<M: Market> {
    pub book_order_keys: BTreeSet<BookOrderKey>,
    pub reduce_only_oids: VecDeque<Oid>,
    pub untriggered_orders: L1Map<Oid, UntriggeredOrder<M>>,
}

// The small/tree split, borrowed sort and last-value rule follow
// RE-001-node115-seqmap-debug/probe.rs. Keep indexmap storage concrete.
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut v: Vec<_> = iter.into_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        if v.len() > 64 {
            Self::Large(v.into_iter().collect())
        } else {
            let mut q = VecDeque::from(v);
            q.shrink_to_fit();
            Self::Small(q)
        }
    }
}
pub struct SeqMap<K, V>(
    pub indexmap::IndexMap<K, V, BuildHasherDefault<std::collections::hash_map::DefaultHasher>>,
);
impl<K: Debug + Ord, V: Debug> Debug for SeqMap<K, V> {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let sorted = self.0.iter().collect::<L1Map<_, _>>();
        sorted.fmt(f)
    }
}
#[derive(Debug)]
pub struct UserCloidTracker {
    pub oid_to_cloid: SeqMap<Oid, Cloid>,
    pub cloid_to_oid: SeqMap<Cloid, Oid>,
}

// Keep a second codegen context for the non-inlined Tif formatter.
pub mod separate {
    #[derive(Debug)]
    pub enum Tif {
        Alo,
        Ioc,
        Gtc,
        FrontendMarket,
        LiquidationMarket,
    }
}
fn erase<T: Debug>(value: &T) -> &dyn Debug {
    value
}
fn main() {
    black_box(visitors());
    black_box(erase::<Option<separate::Tif>> as *const ());
    black_box(erase::<separate::Tif> as *const ());
    black_box(
        std::collections::btree_map::IntoIter::<PriorityKey, BookOrderKey>::next as *const (),
    );
    black_box(<&separate::Tif as Debug>::fmt as *const ());
    black_box(<L1Map<&Oid, &Cloid> as Debug>::fmt as *const ());
    black_box(<L1Map<&Cloid, &Oid> as Debug>::fmt as *const ());
    use std::collections::btree_map::Iter;
    black_box(Iter::<PriorityKey, BookOrderKey>::next as *const ());
    black_box(Iter::<Oid, UntriggeredOrder<Perp>>::next as *const ());
    black_box(Iter::<Oid, UntriggeredOrder<Spot>>::next as *const ());
    black_box(<&Tif as Debug>::fmt as *const ());
    black_box(<&Sz<Spot> as Debug>::fmt as *const ());
    black_box(<&Sz<Perp> as Debug>::fmt as *const ());
    black_box(<&TrailingStopOrder<Spot> as Debug>::fmt as *const ());
    black_box(<&TrailingStopOrder<Perp> as Debug>::fmt as *const ());
    black_box(<&Px<Spot> as Debug>::fmt as *const ());
    black_box(<&Px<Perp> as Debug>::fmt as *const ());
    black_box(<&inner::Time as Debug>::fmt as *const ());
    macro_rules! retain {
      ($($ty:ty),+) => {$(black_box(erase::<$ty> as *const ());)+};
    }
    retain!(
        Option<Tif>,
        VecDeque<Oid>,
        VecDeque<PriorityDequeEntry>,
        &PriorityDequeEntry,
        &PriorityKey,
        &&Oid,
        &&Cloid,
        &&BookOrderKey,
        &LevelKey,
        &&UserCloidTracker,
        OrderCore<Perp>,
        OrderCore<Spot>,
        &&BookOrder<Perp>,
        &&BookOrder<Spot>,
        &Level<Perp>,
        &Level<Spot>,
        &UserState<Perp>,
        &UserState<Spot>,
        &UntriggeredOrder<Perp>,
        &UntriggeredOrder<Spot>
    );
}
