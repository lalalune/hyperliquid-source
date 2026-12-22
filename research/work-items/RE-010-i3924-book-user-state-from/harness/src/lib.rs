//! RE-010 #3924: the node #115 From impl that turns UserStateSerde into BookUserState
//! (0x58c2440 and 0x58c25f0, 431 B each), the serde(from = ...) conversion of a book user state.
//! The new-format field U (an optional L1Map of Oid to UntriggeredOrder) is taken when present;
//! otherwise the legacy untriggered_orders map is converted row by row into UntriggeredOrder::Trigger.
//! Layouts are binary-backed (field offsets, 0xd0-byte legacy rows, drops called). Payload types are
//! layout stand-ins: only their sizes and the two owned buffers of a trigger order (a Vec of u64 and an
//! optional Vec of 32-byte rows) are taken from the node's BTreeMap drop 0x5246090.
//! The drive_* and dropmap_* functions are harness callers, not node code: two callers keep from()
//! out of line, and extra users of the legacy map drop keep that drop out of line, as in the node.
//! All names are ours. MIT.
#![allow(non_snake_case, dead_code)]
use l1::L1Map;
use std::collections::{BTreeSet, VecDeque};
use std::marker::PhantomData;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Oid(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct BookOrderKey(pub u64);
pub struct PerpMarket; pub struct SpotMarket;
pub struct TriggerOrder<M> { pub p0: [u64; 6], pub children: Vec<Oid>, pub p1: [u64; 2], pub extra: Option<Vec<[u64; 4]>>, pub p2: [u64; 11], _m: PhantomData<M> }
pub struct TrailingStopOrder<M> { pub p0: [u64; 6], pub children: Vec<Oid>, pub p1: [u64; 2], pub extra: Option<Vec<[u64; 4]>>, pub p2: [u64; 10], _m: PhantomData<M> }
pub enum UntriggeredOrder<M> { TrailingStop(TrailingStopOrder<M>), Trigger(TriggerOrder<M>) }
pub struct UserStateSerde<M> {
    pub book_order_keys: VecDeque<BookOrderKey>,
    pub reduce_only_oids: BTreeSet<Oid>,
    pub U: Option<L1Map<Oid, UntriggeredOrder<M>>>,
    pub untriggered_orders: L1Map<Oid, TriggerOrder<M>>,
}
pub struct BookUserState<M> { b: VecDeque<BookOrderKey>, r: BTreeSet<Oid>, u: L1Map<Oid, UntriggeredOrder<M>> }
impl<M> From<UserStateSerde<M>> for BookUserState<M> {
    fn from(s: UserStateSerde<M>) -> Self {
        let UserStateSerde { reduce_only_oids, book_order_keys, U, untriggered_orders } = s;
        let u = U.unwrap_or_else(|| untriggered_orders.into_iter().map(|(o, t)| (o, UntriggeredOrder::Trigger(t))).collect());
        BookUserState { r: reduce_only_oids, b: book_order_keys, u }
    }
}
#[unsafe(no_mangle)] pub fn drive_p(s: UserStateSerde<PerpMarket>) -> BookUserState<PerpMarket> { std::hint::black_box(BookUserState::from(std::hint::black_box(s))) }
#[unsafe(no_mangle)] pub fn drive_s2(s: UserStateSerde<SpotMarket>) -> BookUserState<SpotMarket> { BookUserState::from(s) }
#[unsafe(no_mangle)] pub fn drive_p2(s: UserStateSerde<PerpMarket>) -> BookUserState<PerpMarket> { BookUserState::from(s) }
#[unsafe(no_mangle)] pub fn drive_s(s: UserStateSerde<SpotMarket>) -> BookUserState<SpotMarket> { std::hint::black_box(BookUserState::from(std::hint::black_box(s))) }
#[unsafe(no_mangle)] pub fn dropmap_p(m: std::collections::BTreeMap<Oid, TriggerOrder<PerpMarket>>) { drop(m) }
#[unsafe(no_mangle)] pub fn dropmap_p2(m: std::collections::BTreeMap<Oid, TriggerOrder<PerpMarket>>) { drop(std::hint::black_box(m)) }
#[unsafe(no_mangle)] pub fn dropmap_s(m: std::collections::BTreeMap<Oid, TriggerOrder<SpotMarket>>) { drop(m) }
