//! Boundary types and shared helpers of the node #115 `eth_getLogs` handler. Callee bodies are stand-ins; the bloom
//! helpers follow the public alloy interface.
#![allow(dead_code)]
use std::{collections::{BTreeMap, VecDeque}, hint::black_box, sync::Arc};
#[macro_export]
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; $crate::opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* if black_box(false) { panic!() } };
}
macro_rules! clean { ($t:ident) => { impl<T> Drop for $t<T> { fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } black_box(self); } } }; }
#[repr(C)] pub struct E32 { pub a: u64, pub b: u8, pub c: u64, pub d: u8 }
#[derive(Clone, Copy)] pub enum Tag { Latest, Finalized, Safe, Earliest, Pending, Number(u64) }
impl Default for Tag { #[inline] fn default() -> Self { Self::Latest } }
#[derive(Clone, Copy)] pub struct BlockHash { pub canonical: Option<bool>, pub hash: [u8; 32] }
#[derive(Clone, Copy)] pub enum BlockId { Hash(BlockHash), Number(Tag) }
impl From<Tag> for BlockId { #[inline] fn from(t: Tag) -> Self { Self::Number(t) } }
impl From<[u8; 32]> for BlockId { #[inline] fn from(hash: [u8; 32]) -> Self { Self::Hash(BlockHash { canonical: None, hash }) } }
macro_rules! errs { ($($v:ident $(($t:ty))?),*) => { #[repr(align(16))] pub enum EthErr { Payload([u8; 80]), StringPayload(String), E02, E03, HeaderNotFound(BlockId), Boxed(Box<dyn std::error::Error + Send + Sync>), Text(Text), $($v $(($t))?,)* } }; }
errs!(E07, E08, InvalidBlockRange, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, Limit(String), E22, InvalidRewardPercentiles, E24, E25, Timeout(std::time::Duration), E27, E28, E29, E30, E31, E32x, E33, E34, E35, E36);
pub enum StoreErr { Eth(EthErr), E37, E38, E39(E32) }
impl From<EthErr> for StoreErr { fn from(e: EthErr) -> Self { Self::Eth(e) } }
/// 0x38 bytes, tags 0..=2.
pub struct Text<T = ()>([u64; 5], [T; 0]);
clean!(Text);
pub enum Reply { A(Text, u64), B(Text, u64), C }
impl From<StoreErr> for Reply { #[inline(never)] fn from(e: StoreErr) -> Self { black_box(&e); opaque!(); black_box(Reply::C) } }

/// Set-once cell: complete is state 2.
pub struct Lazy { state: std::sync::atomic::AtomicUsize, value: Option<[u8; 32]> }
#[repr(C)]
pub struct AHeader { pub base_fee: Option<u64>, pub blob_gas_used: Option<u64>, pub excess: Option<u64>, pub pad1: [u64; 2], pub extra_data: bytes::Bytes, pub rest: [u64; 20], pub bloom: Bloom, pub rest2: [u64; 4], pub number: u64, pub gas: [u64; 2], pub timestamp: u64, pub tail: [u64; 24] }
/// 0x150 bytes, 16-aligned, five variants behind a 128-bit tag.
pub enum Tx<T = ()> { A(u128, [u64; 38], [T; 0]), B(u128, [u64; 38]), C(u128, [u64; 38]), D(u128, [u64; 38]), E(u128, [u64; 38]) }
clean!(Tx);
pub struct W30(pub [u64; 6]);
pub struct ABody { pub transactions: Vec<Tx>, pub ommers: Vec<AHeader>, pub withdrawals: Option<Vec<W30>> }
#[repr(C)]
pub struct ABlock { pub header: AHeader, pub seal: Lazy, pub body: ABody }
/// Topics and data of a log.
pub struct LogData { pub topics: Vec<[u8; 32]>, pub data: bytes::Bytes }
/// 80 bytes.
pub struct Log { pub address: [u8; 20], pub data: LogData }
/// 40 bytes.
#[repr(C)]
pub struct Receipt(pub Vec<Log>, pub u64, pub bool, pub u8);
/// 0x120 bytes: a transaction and an optional receipt.
pub struct SysTx<T = ()>([u64; 28], [T; 0]);
clean!(SysTx);
pub struct Sys(pub SysTx, pub Option<Vec<Log>>, pub [u64; 5]);
/// Recorded calls: a nested map or a list per address.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct K40 { pub b: bytes::Bytes, pub x: u64 }
pub enum A48 { Ok { gas: u64, bytes: bytes::Bytes }, OutOfGas, Error, Unexpected }
pub type E58 = (K40, A48);
pub struct Inner<T = ()>([u64; 4], [T; 0]);
impl<T> Drop for Inner<T> { #[inline] fn drop(&mut self) { let mut x = self.0[0]; x = black_box(x ^ 1); x = black_box(x ^ 1); x = black_box(x ^ 1); x = black_box(x ^ 1); x = black_box(x ^ 1); if black_box(false) { panic!() }  black_box(self); } }
pub type Calls = ([u8; 20], Inner);
pub enum Tail { Map(BTreeMap<[u8; 20], Inner>), Deque(VecDeque<Calls>) }
#[repr(C)]
pub struct Block { pub block: ABlock, pub receipts: Vec<Receipt>, pub system: Vec<Sys>, pub tail: Tail, pub extra: [u64; 3] }

pub struct Db(u64);
#[derive(Clone)] pub struct Handle { pub db: Arc<Db>, pub flag: u8 }
pub struct Index<T = ()>([u64; 5], [T; 0]);
clean!(Index);
#[repr(C)]
pub struct Store<T = ()> { pub head: Vec<u8>, pub pad: [u64; 2], pub index: Index<T>, pub bytes: Vec<u8>, pub handle: Handle }
/// 17-byte caller address.
pub type Ip = std::net::IpAddr;

const _: () = { assert!(size_of::<Reply>() == 56 && size_of::<Tx>() == 336 && size_of::<Receipt>() == 40 && size_of::<ABlock>() == 0x378 && size_of::<Block>() == 0x3e0 && size_of::<Store>() == 0x78 && size_of::<EthErr>() == 0x60 && size_of::<StoreErr>() == 0x60); };
#[derive(Clone, Copy)] pub struct Bloom(pub [u8; 256]);
impl Bloom {
    #[inline] fn covers(&self, other: &Self) -> bool { std::iter::zip(&self.0, &other.0).fold(0, |acc, (a, b)| acc | (b & !a)) == 0 }
    pub fn contains(&self, other: &Self) -> bool { self.covers(other) }
}
#[derive(Default)] pub struct BloomFilter(pub Vec<Bloom>);
impl BloomFilter { pub fn matches(&self, bloom: Bloom) -> bool { self.0.is_empty() || self.0.iter().any(|a| bloom.contains(a)) } }
impl From<Vec<Bloom>> for BloomFilter { fn from(v: Vec<Bloom>) -> Self { Self(v) } }
#[derive(Clone, Copy)] pub struct Seed(u64);
impl std::hash::BuildHasher for Seed { type Hasher = std::hash::DefaultHasher; fn build_hasher(&self) -> Self::Hasher { Default::default() } }
pub struct FilterSet<T> { pub set: std::collections::HashSet<T, Seed>, pub cached: std::sync::OnceLock<BloomFilter> }
fn raw<T>(b: &T) -> Bloom { black_box(b); opaque!(); black_box(Bloom([0; 256])) }
impl<T> FilterSet<T> {
    #[inline] pub fn len(&self) -> usize { self.set.len() }
    pub fn iter(&self) -> std::collections::hash_set::Iter<'_, T> { self.set.iter() }
    pub fn blooms(&self) -> BloomFilter { self.iter().map(|a| raw(a)).collect::<Vec<Bloom>>().into() }
}
pub enum Bounds { Range { from: Option<Tag>, to: Option<Tag> }, At([u8; 32]) }
pub struct Filter { pub bounds: Bounds, pub address: FilterSet<[u8; 20]>, pub topics: [FilterSet<[u8; 32]>; 4] }
pub fn address_filter(address: &FilterSet<[u8; 20]>) -> BloomFilter { address.blooms() }
pub fn topics_filter(topics: &[FilterSet<[u8; 32]>]) -> Vec<BloomFilter> { topics.iter().map(|t| t.blooms()).collect() }
/// Other users of the shared collects, as `FilterSet::bloom_filter` in alloy.
#[inline(never)] pub fn address_blooms(f: &FilterSet<[u8; 20]>) -> BloomFilter { f.blooms() }
#[inline(never)] pub fn topic_blooms(f: &FilterSet<[u8; 32]>) -> BloomFilter { f.blooms() }
pub fn matches_address(bloom: Bloom, filter: &BloomFilter) -> bool { filter.matches(bloom) }
pub fn matches_topics(bloom: Bloom, filters: &[BloomFilter]) -> bool {
    if filters.is_empty() { return true; }
    for filter in filters { if !filter.matches(bloom) { return false; } }
    true
}
/// 0xd8 bytes.
#[repr(C)] pub struct RpcLog { pub a: [u64; 8], pub data: LogData, pub b: [u64; 12] }
pub const MAX_RANGE: u64 = 1000;
#[inline(never)]
pub fn seconds(t: f64) -> std::time::Duration { std::time::Duration::from_secs_f64(t) }
/// Appends the matching logs of one block and charges the response budget.
#[inline(never)]
pub fn collect(out: &mut Vec<RpcLog>, budget: &mut u64, f: &Filter, b: &ABlock, r: &[Receipt], removed: bool) -> Result<(), StoreErr> { black_box((out, budget, f, b, r, removed)); opaque!(); black_box(Ok(())) }
const _: () = assert!(size_of::<Filter>() == 0x190 && size_of::<RpcLog>() == 0xd8 && size_of::<FilterSet<[u8; 32]>>() == 0x48 && size_of::<BlockId>() == 40);
/// Resolves an optional block selector against the current head (0x232df90).
pub fn resolve<T: Copy>(s: &Store, id: Option<BlockId>, head: u64, _t: T) -> Option<u64> { black_box((s, &id, head)); opaque!(); black_box(None) }
pub struct Head(u64);
/// Current head height (0x2a06710).
pub fn head<T: Copy>(h: &Head, _t: T) -> u64 { black_box(h); opaque!(); black_box(0) }
pub struct Charges(u64);
impl Charges {
    /// Charges a client for a wide query; true rejects it (0x2502740).
    #[track_caller]
    pub fn over<T: Copy>(&self, ip: &Ip, n: &u64, _t: T) -> bool { black_box((self, ip, n, std::panic::Location::caller())); opaque!(); black_box(false) }
}
impl Default for BlockId { #[inline] fn default() -> Self { Self::Number(Tag::Latest) } }
