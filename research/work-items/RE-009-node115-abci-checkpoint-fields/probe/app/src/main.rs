use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Compiler context only. Entry points keep independent instantiations alive.
pub struct V(u64);
impl Serialize for V {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(black_box(self.0))
    }
}

#[inline(never)]
fn save(v: &V, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[inline(never)]
fn other(a: u64, b: &str) -> anyhow::Error {
    anyhow::anyhow!("other {a} {b}")
}

#[inline(never)]
fn save2(v: &V, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[derive(Serialize)]
pub struct BucketGuard {
    last_bucket: u64,
    bucket_millis: std::num::NonZeroU64,
}

#[inline(never)]
fn save_guard(g: &BucketGuard, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px {
    open_px: Option<Duration>,
    close_px: Option<Duration>,
    high_px: Option<Duration>,
    low_px: Option<Duration>,
    mark_px: Option<Duration>,
    partial_liquidation_cooldown: Option<Duration>,
}

#[inline(never)]
fn save_px(g: &Px, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px0 {
    entry_px: Option<Duration>,
    exit_px: Option<Duration>,
    high_px: Option<Duration>,
    low_px: Option<Duration>,
    mark_px: Option<Duration>,
    #[serde(rename = "A")]
    amount: Option<Duration>,
}

#[inline(never)]
fn save_px0(g: &Px0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px1 {
    bid_px: Option<Duration>,
    ask_px: Option<Duration>,
    high_px: Option<Duration>,
    low_px: Option<Duration>,
    mark_px: Option<Duration>,
    settle_price: Option<Duration>,
}

#[inline(never)]
fn save_px1(g: &Px1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px2 {
    funding: Option<Duration>,
    premium: Option<Duration>,
    high_px: Option<Duration>,
    low_px: Option<Duration>,
    mark_px: Option<Duration>,
    index_px_value: Option<Duration>,
}

#[inline(never)]
fn save_px2(g: &Px2, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct GossipPriorityGasAuctions(Vec<GossipPriorityGasAuction>);
#[derive(Serialize)]
pub enum NodeIp {
    Ip(std::net::Ipv4Addr),
}
#[derive(Serialize)]
pub struct GasAuction {
    bucket_guard: BucketGuard,
    start_gas_wei: Wei,
    end_gas_wei: Option<Wei>,
    token: usize,
    initial_gas_to_last_auction_gas_ratio: NonZeroU64,
    min_gas: Wei,
}
#[derive(Serialize)]
pub struct GossipPriorityGasAuction {
    a: GasAuction,
    cw: Option<NodeIp>,
    pw: Option<NodeIp>,
}

#[derive(Serialize)]
pub struct GossipPriorityParams {
    gm: u64,
}

#[derive(Serialize)]
pub struct PriorityRateDelayParams {
    d: Duration,
    #[serde(rename = "D")]
    upper: Duration,
    r: f64,
    b: Option<Duration>,
    a: bool,
    #[serde(rename = "A")]
    amount: Option<Duration>,
}
#[derive(Serialize)]
pub struct PriorityTracker {
    gpa: Option<GossipPriorityGasAuctions>,
    gpc: GossipPriorityParams,
    pgp: Paid,
    prp: PriorityRateDelayParams,
    mdb: Wei,
}
#[derive(Serialize)]
pub struct PriorityGasPaid {
    #[serde(skip_serializing_if = "zero")]
    w: u64,
    #[serde(skip_serializing_if = "zero")]
    u: u64,
    #[serde(rename = "C", skip_serializing_if = "zero")]
    c: i64,
    #[serde(rename = "P", skip_serializing_if = "zero")]
    p: i64,
}
fn zero<T: Default + PartialEq>(a: &T) -> bool {
    *a == T::default()
}
#[repr(C)]
pub struct Row(PriorityGasPaid, u64, User);
// Only the first vector is traversed. The six words witness the enclosing extent.
pub struct Paid(Vec<Row>, [u64; 6]);
fn pair(r: &Row) -> Entry<'_> {
    Entry(&r.2, &r.0)
}
pub struct Entries<'a>(std::slice::Iter<'a, Row>);
impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(pair)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<'a> IntoIterator for &'a Paid {
    type Item = Entry<'a>;
    type IntoIter = Entries<'a>;
    fn into_iter(self) -> Self::IntoIter {
        Entries(self.0.iter())
    }
}
impl Serialize for Paid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}

pub struct Extra0(Vec<Row>);
impl Serialize for Extra0 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|r| Entry(&r.2, &r.0.w)))
    }
}

pub struct Extra1(Vec<Row>);
impl Serialize for Extra1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|r| Entry(&r.2, &r.0.p)))
    }
}

pub struct Entry<'a, T = PriorityGasPaid>(&'a User, &'a T);
impl<T: Serialize> Serialize for Entry<'_, T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = match s.serialize_tuple(2) {
            Ok(t) => t,
            Err(e) => return Err(e),
        };
        tuple.serialize_element(self.0)?;
        tuple.serialize_element(self.1)?;
        tuple.end()
    }
}
#[derive(Serialize)]
pub struct Exchange {
    partial_liquidation_cooldown: Option<Duration>,
    pt: PriorityTracker,
}
#[inline(never)]
fn save_exchange(g: &Exchange, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

use fu::{Duration, Wei};
#[derive(Serialize)]
pub struct Exchange0 {
    field0: Option<Duration>,
    other0: Extra0,
    pt: PriorityTracker,
}
#[inline(never)]
fn save_exchange0(g: &Exchange0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
#[derive(Serialize)]
pub struct Exchange1 {
    field1: Option<Duration>,
    other1: Extra1,
    pt: PriorityTracker,
}
#[inline(never)]
fn save_exchange1(g: &Exchange1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
fn keep_priority_writers() {
    black_box(save_exchange0 as fn(&Exchange0, &str) -> anyhow::Result<()>);
    black_box(save_exchange1 as fn(&Exchange1, &str) -> anyhow::Result<()>);
    black_box(save_exchange as fn(&Exchange, &str) -> anyhow::Result<()>);
}

use std::collections::btree_map;
use std::collections::BTreeMap;
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum L1Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(i) => i.next().map(|(k, v)| (k, v)),
            Self::Large(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(i) => i.size_hint(),
            Self::Large(i) => i.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        match self {
            Self::Small(d) => L1Iter::Small(d.iter()),
            Self::Large(m) => L1Iter::Large(m.iter()),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(IterWrap(self.iter()))
    }
}
pub struct IterWrap<'a, K, V>(pub L1Iter<'a, K, V>);
impl<'a, K, V> Iterator for IterWrap<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

pub type User = Address;
#[derive(Serialize)]
pub struct Misc {
    apw: Duration,
    ape: bool,
    tse: bool,
    mts: u64,
    nts: u64,
    uts: L1Map<User, u64>,
    scri: bool,
}
// Two parents keep the msc field out of line.
#[derive(Serialize)]
pub struct Parent0 {
    t0: u64,
    msc: Misc,
    f0: bool,
}
#[inline(never)]
fn save_m0(g: &Parent0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
#[derive(Serialize)]
pub struct Parent1 {
    t1: u64,
    msc: Misc,
    f1: bool,
}
#[inline(never)]
fn save_m1(g: &Parent1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
// Additional bool keys prevent specialization on scri.
#[derive(Serialize)]
pub struct Long0 {
    other0_0: bool,
    other0_1: bool,
    other0_2: bool,
    other0_3: bool,
    other0_4: bool,
    other0_5: bool,
    other0_6: bool,
    other0_7: bool,
    other0_8: bool,
    other0_9: bool,
    other0_10: bool,
    other0_11: bool,
    other0_12: bool,
    other0_13: bool,
    active: bool,
}
#[inline(never)]
fn long0(g: &Long0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

use fu::{BucketCounter, BucketLimits, Time};
use std::num::NonZeroU64;

#[derive(Serialize)]
#[serde(transparent)]
pub struct UsdcNtl(u64);
#[derive(Serialize)]
#[serde(transparent)]
pub struct ScaledVlm(u64);
#[derive(Serialize)]
#[serde(transparent)]
pub struct UsdcNtli(i64);
#[derive(Serialize)]
pub struct BackstopLiquidatorTokenParams {
    p: Option<u64>,
    #[serde(rename = "P")]
    upper: Option<u64>,
    c: Option<UsdcNtl>,
}
#[derive(Serialize)]
pub struct BackstopLiquidator {
    e: Option<Duration>,
    er: Vec<(usize, BackstopLiquidatorTokenParams)>,
    #[serde(skip)]
    // Opaque, non-serialized index storage in the layout witness.
    _index: [u64; 6],
}
#[derive(Serialize)]
pub struct RateCurve {
    i: u64,
    a: u64,
    k: u64,
    u: u64,
}
#[derive(Serialize)]
pub struct ReserveLegState {
    t: u64,
    m: Wei,
    u: Wei,
    i: u64,
}
#[derive(Serialize)]
pub struct LegMap<T>([T; 2]);
#[derive(Serialize)]
pub struct Reserve {
    #[serde(rename = "T")]
    time: Time,
    t: Wei,
    #[serde(rename = "P")]
    upper: Wei,
    pc: Wei,
    #[serde(rename = "M")]
    max: Option<NonZeroU64>,
    m: Option<NonZeroU64>,
    l: LegMap<ReserveLegState>,
    y: RateCurve,
    o: u64,
    v: Option<u64>,
}
#[derive(Serialize)]
pub struct Reserves {
    p: bool,
    t: u64,
    u: L1Map<usize, Reserve>,
}
#[derive(Serialize)]
pub struct UserTokenLegState {
    b: Wei,
    s: u64,
}
#[derive(Serialize)]
pub struct BoleUserState {
    t: L1Map<usize, LegMap<UserTokenLegState>>,
    o: UserCounter,
}
#[derive(Serialize)]
pub struct BolePool {
    dp: bool,
    du: bool,
    o: bool,
    os: bool,
    pmmt: u64,
    pmmu: u64,
    e: bool,
    pmv: ScaledVlm,
    pma: UsdcNtli,
    r: Reserves,
    p: f64,
    n: f64,
    b: BackstopLiquidator,
    bog: BucketGuard,
    pmdl: BucketLimits,
    pml: BucketLimits,
    uobc: BucketCounter,
    ubgl: BucketLimits,
    ubul: BucketLimits,
    bwo: bool,
    mbs: UsdcNtl,
    u: L1Map<User, BoleUserState>,
}
#[derive(Serialize)]
// Distinct outer types retain the shared field method. Record keeps keys dynamic.
pub struct Locus0 {
    name0: u64,
    blp: BolePool,
}
#[derive(Serialize)]
pub struct Locus1 {
    name1: bool,
    blp: BolePool,
}
#[derive(Serialize)]
pub struct Record {
    one: UsdcNtl,
    two: UsdcNtli,
    interval: BucketGuard,
    more: f64,
    last: u64,
    max: UsdcNtl,
    min: UsdcNtli,
    threshold: UsdcNtl,
    bottom: UsdcNtli,
    delay: BucketGuard,
    price: f64,
    count: u64,
    threshold_delta: UsdcNtl,
    bottom_delta: UsdcNtli,
    delay_delta: BucketGuard,
    price_delta: f64,
    count_delta: u64,
    start: UsdcNtl,
    end: UsdcNtli,
    edge: BucketGuard,
    second: f64,
    total: u64,
}
#[inline(never)]
fn save_l0(g: &Locus0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
#[inline(never)]
fn save_l1(g: &Locus1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
#[inline(never)]
fn save_extra(g: &Record, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
#[serde(transparent)]
pub struct UserCounter(BucketCounter);

#[inline(never)]
fn save_r(g: &Reserves, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
#[inline(never)]
fn save_b(g: &BackstopLiquidator, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
fn main() {
    black_box(save_r as fn(&Reserves, &str) -> anyhow::Result<()>);
    black_box(save_b as fn(&BackstopLiquidator, &str) -> anyhow::Result<()>);
    black_box(save_l0 as fn(&Locus0, &str) -> anyhow::Result<()>);
    black_box(save_l1 as fn(&Locus1, &str) -> anyhow::Result<()>);
    black_box(save_extra as fn(&Record, &str) -> anyhow::Result<()>);
    black_box(long0 as fn(&Long0, &str) -> anyhow::Result<()>);
    black_box(save_m0 as fn(&Parent0, &str) -> anyhow::Result<()>);
    black_box(save_m1 as fn(&Parent1, &str) -> anyhow::Result<()>);

    keep_priority_writers();
    black_box(save_px0 as fn(&Px0, &str) -> anyhow::Result<()>);
    black_box(save_px1 as fn(&Px1, &str) -> anyhow::Result<()>);
    black_box(save_px2 as fn(&Px2, &str) -> anyhow::Result<()>);
    black_box(save_px as fn(&Px, &str) -> anyhow::Result<()>);
    black_box(save_guard as fn(&BucketGuard, &str) -> anyhow::Result<()>);
    black_box(save2 as fn(&V, &str) -> anyhow::Result<()>);
    black_box(other as fn(u64, &str) -> anyhow::Error);
    black_box(save as fn(&V, &str) -> anyhow::Result<()>);
}

#[cfg(test)]
mod cases;
