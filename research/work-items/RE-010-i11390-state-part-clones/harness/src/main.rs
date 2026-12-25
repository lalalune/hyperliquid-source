//! Compile-only (MIT, never run): derived clones of records of the exchange and consensus state.
//! Field order and layout follow the #115 bodies (README); the type names are descriptive.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::{NonZeroI32, NonZeroU64};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Two-form map: a ring of rows, or a tree.
#[derive(Clone)]
enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
#[derive(Clone)]
pub struct Map<K, V> { store: Store<K, V> }

macro_rules! ids { ($t:ty: $($n:ident)*) => { $( #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct $n(pub $t); )* } }
ids!(u64: Amount Oid Sz);
ids!(usize: Perp Spot Token);
ids!(NonZeroU64: Px);
ids!([u8; 20]: User);
ids!([u8; 32]: Hash);
/// 12 bytes with a nonzero first word, as chrono's `NaiveDateTime`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time { date: NonZeroI32, secs: u32, nanos: u32 }

#[cfg(fee)]
pub mod fee {
    use super::*;
    #[derive(Clone)] pub struct Rates<T = f64> { a: T, b: T, c: T, d: T }
    #[derive(Clone)] pub struct Trial { b: Rates, n: Rates, e: NonZeroI32 }
    #[derive(Clone)] pub struct Schedule { r: Rates, b: f64, t: Option<Trial>, s: f64 }
    #[derive(Clone)] pub struct TokenState { a: [u64; 6] }
    #[derive(Clone)] pub struct UserState { r: Option<User>, f: Option<Schedule>, m: Map<User, u64>, l: Option<NonZeroI32>, t: Map<Token, TokenState> }
}

#[cfg(order)]
pub mod order {
    use super::*;
    #[derive(Clone, Copy)] pub enum Side { Bid, Ask }
    #[derive(Clone, Copy)] pub enum TpSl { Tp, Sl }
    #[derive(Clone, Copy)] pub struct H128(pub [u8; 16]);
    #[derive(Clone, Copy)] pub struct Cloid(pub H128);
    #[derive(Clone, Copy)] pub struct PxN(pub std::num::NonZeroU64);
    /// The 16-byte head of RE-006-node115-order-core-clone: only its ABI shape is known.
    #[derive(Clone, Copy)] pub enum Head { A(u64), B(&'static u64) }
    #[derive(Clone, Copy)] pub struct TwapId(pub u64);
    #[derive(Clone, Copy)] pub enum Description {
        Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit, CloseForVaultWithdrawal, SpotDustConversion,
        BorrowLendLiquidation, TwapSlice(TwapId), TrailingStopMarket,
    }
    #[derive(Clone)] pub struct Relationships { pub children: Vec<Oid>, pub parent: Option<Oid>, pub sibling: Option<Oid> }
    #[derive(Clone, Copy)] pub struct BuilderShare { pub b: User, pub s: u64 }
    #[derive(Clone)] pub struct Builder { pub f: u64, pub s: Vec<BuilderShare>, pub b: User }
}

/// One copy of the order types per market. The copies share the parts above, which decides the unit split.
#[cfg(order)]
macro_rules! market { ($($m:ident)*) => { $( pub mod $m {
    use super::*; use super::order::*;
    #[derive(Clone)] pub struct Core {
        timestamp: u64, head: Head, reduce_only: bool, relationships: Relationships, description: Description,
        cloid: Option<Cloid>, builder: Option<Builder>, side: Side, limit_px: PxN,
    }
    #[derive(Clone)] pub struct TriggerOrder { core: Core, is_market: bool, trigger_px: PxN, tpsl: TpSl }
    #[derive(Clone)] pub enum Retrace { Pct(u64), Px(PxN) }
    #[derive(Clone)] pub struct TrailingStop { a: Option<PxN>, b: Option<PxN>, c: Core, r: Retrace }
    #[derive(Clone)] pub enum Untriggered { Trigger(TriggerOrder), TrailingStop(TrailingStop) }
    pub type Pair = (Oid, Untriggered);
} )* } }
#[cfg(order)]
market!(m0 m1);

/// The perpetual oracle record. Two fields go through type parameters: that only decides what the compiler inlines first.
#[cfg(oracle)]
pub mod oracle {
    use super::*;
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum Kind { Spot, Mark, External }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum Special { A, B }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum Key { Special(Special), Perp(Perp, Kind) }
    #[derive(Clone)] pub struct KindMap<T>(pub [T; 3]);
    #[derive(Clone)] pub struct KindPx { u: Time, p: Px, d: Px }
    #[derive(Clone)] pub struct Latest<V> { t: Time, v: V }
    #[derive(Clone)] pub struct Bucket { last: u64, millis: NonZeroU64 }
    #[derive(Clone)] pub struct Median<V> { v: Map<User, Latest<V>>, b: Bucket, m: Option<V> }
    #[derive(Clone, Copy)] pub struct Guard { d: f64, first: Option<Time>, last: Option<Time> }
    #[derive(Clone, Copy)] pub struct Config { a: f64, b: f64, c: f64 }
    #[derive(Clone)] pub struct Change { a: Option<f64>, b: Option<f64>, c: Option<bool> }
    #[derive(Clone)] pub struct Configs { d: Config, m: Map<Key, Change> }
    #[derive(Clone)] pub struct Reference { k: Map<Key, Median<Px>>, u: Map<User, Time>, c: Configs, g: Map<Key, Guard> }
    #[derive(Clone, Copy)] pub struct Ema { num: f64, denom: f64, decay: f64, last: Option<Time>, n: usize }
    #[derive(Clone)] pub struct PxEma(pub Ema);
    #[derive(Clone)] pub struct Tracker { e: Map<Perp, Ema>, g: Guard }
    #[derive(Clone)] pub struct Oracle<M = Tracker, G = Map<Key, Guard>> {
        pxs: Vec<KindMap<KindPx>>, guard: Guard, reference: Reference, mid: M, mark: Map<Perp, PxEma>,
        spot: Map<Perp, Spot>, a: Map<Perp, Px>, b: Map<Perp, Px>, guards: G,
    }
    #[inline(never)] pub fn two(b: &Oracle) -> Box<(Oracle, Oracle)> { Box::new((b.clone(), b.clone())) }
}

/// A 0x90-byte row with a text. Field meanings are unknown; several declaration orders give the same body.
#[cfg(row)]
mod row {
    #[derive(Clone, Copy)] pub struct Two(u64, u64);
    #[derive(Clone, Copy)] pub struct Three(u64, u64, u64);
    #[derive(Clone, Copy)] pub enum Flag { A, B }
    #[derive(Clone)] pub struct Row {
        text: String, p: [u64; 2], e: Two, f: Two, a: Option<f64>, b: Option<f64>, c: f64, flag: Flag, d: Three,
    }
}
/// Three running averages, as the 96-byte rows of RE-007-node115-context-row-clone.
#[cfg(triple)]
mod triple {
    #[derive(Clone)] pub struct Unit;
    #[derive(Clone)] pub struct Average<T> { num: f64, denom: f64, last: super::Time, unit: std::marker::PhantomData<T> }
    pub type Row = [Average<Unit>; 3];
}
/// Replacing the broadcaster policy of the mempool: two ordered sets, a word and a flag.
#[cfg(policy)]
mod policy {
    use std::collections::BTreeSet;
    #[derive(Clone, PartialEq)] pub struct Policy<A, B> { a: BTreeSet<A>, b: BTreeSet<B>, n: u64, flag: bool }
    pub struct Source<A, B> { before: [u64; 10], policy: Policy<A, B> }
    #[inline(never)]
    pub fn replace<A: Copy + Ord, B: Copy + Ord>(to: &mut Policy<A, B>, from: &Source<A, B>) -> bool {
        if *to == from.policy { return false; }
        *to = from.policy.clone();
        true
    }
    /// A second user of the set of `B`: it keeps `IntoIter::dying_next` out of line, so the drop is inlined up to that call.
    #[inline(never)]
    pub fn drain<T: Copy + Ord>(s: BTreeSet<T>, f: fn(T)) { for x in s { f(x) } }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct K0(pub [u8; 20]);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct K1(pub [u8; 20]);
}
#[cfg(block)]
pub mod block {
    use super::*;
    #[derive(Clone, Copy)] pub struct Signature { r: [u64; 4], s: [u64; 4], v: u8 }
    /// Generic, so its clone is not reduced to a plain copy before monomorphization.
    #[derive(Clone)] pub struct Digest<T>(T);
    #[derive(Clone)] pub struct Qc { a: u64, b: u64, round: u64, d: u64, e: u64, hash: Digest<[u8; 32]>, signatures: Map<User, Signature> }
    #[derive(Clone)] pub struct Tc { round: u64, qc: Qc, timeouts: Map<User, (u64, Signature)> }
    #[derive(Clone)] pub struct Timeout { tc: Tc, qc: Option<Qc> }
    #[derive(Clone)] pub enum Justification { Quorum(Qc), Timeout(Timeout) }
    #[derive(Clone)] pub struct Block { proposer: User, parents: Vec<Hash>, time: Time, justification: Justification }
    #[inline(never)] pub fn two(b: &Block) -> Box<(Block, Block)> { Box::new((b.clone(), b.clone())) }
}

#[allow(unused_macros)]
macro_rules! keep { ($($t:ty)*) => { $( black_box(<$t as Clone>::clone as fn(&$t) -> $t); )* } }

fn main() {
    #[cfg(row)] keep!(Vec<row::Row>);
    #[cfg(triple)] keep!(Vec<triple::Row>);
    #[cfg(policy)] black_box(policy::replace::<policy::K0, policy::K1> as fn(&mut _, &_) -> bool);
    #[cfg(policy)] black_box(policy::drain::<policy::K1> as fn(_, _));
    #[cfg(fee)] keep!(Vec<fee::UserState> Map<User, fee::UserState> Vec<(User, fee::UserState)>);
    #[cfg(order)] keep!(m0::Pair m1::Pair m0::Untriggered Map<Oid, m0::Untriggered> m1::Untriggered Map<Oid, m1::Untriggered>);
    #[cfg(oracle)] black_box(oracle::two as fn(&oracle::Oracle) -> _);
    #[cfg(block)] black_box(block::two as fn(&block::Block) -> _);
}
