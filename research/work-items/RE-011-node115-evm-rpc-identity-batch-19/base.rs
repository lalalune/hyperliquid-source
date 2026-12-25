//! Boundary types of the node #115 `eth_getTransactionReceipt` handler: sizes, drop behaviour and niches only.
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
impl Tag { #[inline] pub const fn is_pending(&self) -> bool { matches!(self, Self::Pending) } }
#[derive(Clone, Copy)] pub struct U64(pub [u64; 1]);
impl U64 { #[inline] pub fn to<T: From<u64>>(&self) -> T { T::from(self.0[0]) } }
#[derive(Clone, Copy)] pub enum BlockId { Hash([u64; 5]), Number(Tag) }
macro_rules! errs { ($($v:ident),*) => { #[repr(align(16))] pub enum EthErr { Payload([u8; 80]), StringPayload(String), E02, E03, HeaderNotFound(BlockId), Boxed(Box<dyn std::error::Error + Send + Sync>), Text(Text), $($v,)* } }; }
errs!(E07, E08, InvalidBlockRange, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, InvalidRewardPercentiles, E24, E25, E26, E27, E28, E29, E30, E31, E32x, E33, E34, E35, E36);
pub enum StoreErr { Eth(EthErr), E37, E38, E39(E32) }
impl From<E32> for StoreErr { fn from(e: E32) -> Self { Self::E39(e) } }
impl From<EthErr> for StoreErr { fn from(e: EthErr) -> Self { Self::Eth(e) } }
/// 0x38 bytes, tags 0..=2.
pub struct Text<T = ()>([u64; 5], [T; 0]);
clean!(Text);
pub enum Reply { A(Text, u64), B(Text, u64), C }
impl From<StoreErr> for Reply { #[inline(never)] fn from(e: StoreErr) -> Self { black_box(&e); opaque!(); black_box(Reply::C) } }

/// Set-once cell: complete is state 2.
pub struct Lazy { state: std::sync::atomic::AtomicUsize, value: Option<[u8; 32]> }
impl Lazy {
    #[inline]
    pub fn get(&self, h: &AHeader) -> &[u8; 32] {
        if self.state.load(std::sync::atomic::Ordering::Acquire) != 2 { fill::<_, ()>(self, h, ()); }
        unsafe { self.value.as_ref().unwrap_unchecked() }
    }
}
#[cold]
fn fill<H, T: Copy>(l: &Lazy, h: &H, _t: T) { black_box((l, h)); opaque!(); }
#[repr(C)]
pub struct AHeader { pub base_fee: Option<u64>, pub blob_gas_used: Option<u64>, pub excess: Option<u64>, pub pad1: [u64; 2], pub extra_data: bytes::Bytes, pub rest: [u64; 56], pub number: u64, pub gas: [u64; 2], pub timestamp: u64, pub tail: [u64; 24] }
/// 0x150 bytes, 16-aligned, five variants behind a 128-bit tag.
pub enum Tx<T = ()> { A(u128, [u64; 38], [T; 0]), B(u128, [u64; 38]), C(u128, [u64; 38]), D(u128, [u64; 38]), E(u128, [u64; 38]) }
clean!(Tx);
pub struct W30(pub [u64; 6]);
pub struct ABody { pub transactions: Vec<Tx>, pub ommers: Vec<AHeader>, pub withdrawals: Option<Vec<W30>> }
#[repr(C)]
pub struct ABlock { pub header: AHeader, pub seal: Lazy, pub body: ABody }
impl ABlock {
    #[inline] pub fn hash(&self) -> [u8; 32] { *self.seal.get(&self.header) }
    #[inline] pub fn into_body(self) -> ABody { self.body }
}
/// Topics and data of a log.
pub struct LogData { pub topics: Vec<[u8; 32]>, pub data: bytes::Bytes }
/// 80 bytes.
pub struct Log { pub address: [u8; 20], pub data: LogData }
pub struct Logs<T = ()>(std::mem::ManuallyDrop<Vec<u64>>, [T; 0]);
/// 40 bytes.
#[repr(C)]
pub struct Receipt(pub Vec<Log>, pub u64, pub bool, pub u8);
/// Boundary for the copy of a log list.
fn logs<T: Copy>(v: &Vec<Log>, _t: T) -> Vec<Log> { black_box(v); opaque!(); black_box(Vec::new()) }
impl Clone for Receipt { #[inline] fn clone(&self) -> Self { Receipt(logs(&self.0, ()), self.1, self.2, self.3) } }
clean!(Logs);
/// 0x120 bytes: a transaction and an optional receipt.
pub struct SysTx<T = ()>([u64; 28], [T; 0]);
clean!(SysTx);
pub struct Sys(pub SysTx, pub Option<Vec<Log>>, pub [u64; 5]);
/// Recorded calls: a nested map or a list per address.
pub struct E58 { pub a: bytes::Bytes, pub b: Vec<u8>, pub c: Vec<u8>, pub pad: u64 }
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct K40 { pub b: bytes::Bytes, pub x: u64 }
pub enum A48 { WithBytes(u64, bytes::Bytes), Other([u64; 5]) }
pub enum Inner { Map(BTreeMap<K40, A48>), Deque(VecDeque<E58>) }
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

#[derive(Default)] pub struct Output { pub base_fee: Vec<u128>, pub ratio: Vec<f64>, pub blob_fee: Vec<u128>, pub blob_ratio: Vec<f64>, pub reward: Option<Vec<Vec<u128>>>, pub oldest: u64 }
const _: () = { assert!(size_of::<Output>() == 0x80 && size_of::<Reply>() == 56 && size_of::<Tx>() == 336 && size_of::<Receipt>() == 40 && size_of::<ABlock>() == 0x378 && size_of::<Block>() == 0x3e0 && size_of::<Store>() == 0x78 && size_of::<EthErr>() == 0x60 && size_of::<StoreErr>() == 0x60); };
#[derive(Clone, Copy)] pub struct FeeParams { pub denominator: u128, pub elasticity: u128 }
#[inline(never)] pub fn next_fee(used: u64, limit: u64, fee: u64, p: FeeParams) -> u64 { black_box((used, limit, fee, &p)); opaque!(); black_box(0) }
pub fn exponential<T: Copy>(factor: u128, n: u128, d: u128, _t: T) -> u128 { black_box((factor, n, d)); opaque!(); black_box(0) }
#[derive(Clone, Copy)] pub struct BlobParams { pub target: u64, pub max: u64, pub fraction: u128, pub min_fee: u128, pub per_tx: u64, pub cost: u64 }
impl BlobParams { #[inline] pub const fn cancun() -> Self { Self { target: 3, max: 6, fraction: 3338477, min_fee: 1, per_tx: 6, cost: 0 } }
    #[inline] pub fn fee(&self, excess: u64) -> u128 { exponential(self.min_fee, excess as u128, self.fraction, ()) } }
impl AHeader {
    #[inline(never)] pub fn next_excess(&self, p: &BlobParams) -> Option<u64> { black_box((self, p)); opaque!(); black_box(None) }
    #[inline] pub fn blob_fee(&self, p: BlobParams) -> Option<u128> { Some(p.fee(self.excess?)) }
    #[inline] pub fn next_blob_fee(&self, p: BlobParams) -> Option<u128> { Some(p.fee(self.next_excess(&p)?)) }
    #[inline] pub fn next_base_fee(&self, p: FeeParams) -> Option<u64> { Some(next_fee(self.gas[1], self.gas[0], self.base_fee?, p)) }
}
/// Slot positions of the real vtable: the clone hook is the second method.
pub trait Hardfork: Send + Sync { fn first(&self) {} fn clone_raw(&self) -> *mut (); fn third(&self) {} fn name(&self) -> &str; }
impl Clone for Box<dyn Hardfork> {
    #[inline]
    fn clone(&self) -> Self {
        let mut fat: *const dyn Hardfork = &**self;
        unsafe { *(&raw mut fat).cast::<*mut ()>() = (**self).clone_raw(); Box::from_raw(fat as *mut dyn Hardfork) }
    }
}
#[derive(Clone, Copy)] pub enum Condition { Block(u64), Ttd { at: u64, fork: Option<u64>, total: [u64; 4] }, Timestamp(u64), Never }
impl Condition { #[inline] pub fn active_at(&self, t: u64) -> bool { matches!(self, Self::Timestamp(x) if t >= *x) } }
pub struct Forks { pub pad: [u64; 3], pub map: BTreeMap<&'static str, Condition> }
impl Forks {
    pub fn get<T: Copy>(&self, f: Box<dyn Hardfork>, _t: T) -> Option<Condition> { black_box((self, &f)); opaque!(); black_box(None) }
    #[inline] pub fn fork(&self, f: Box<dyn Hardfork>) -> Condition { self.get(f, ()).unwrap_or(Condition::Never) }
}
pub enum ParamsKind { Constant(FeeParams), Variable(Vec<(Box<dyn Hardfork>, FeeParams)>) }
#[repr(C)] pub struct Spec { pub pad: [std::sync::atomic::AtomicU64; 0x6f0 / 8 - 2], pub params: ParamsKind, pub forks: Forks }
pub const ETHEREUM: FeeParams = FeeParams { denominator: 8, elasticity: 2 };
impl Spec {
    #[inline] pub fn params_at(&self, t: u64) -> FeeParams {
        match &self.params {
            ParamsKind::Constant(p) => *p,
            ParamsKind::Variable(v) => {
                for (f, p) in v.iter().rev() { if self.forks.fork(f.clone()).active_at(t) { return *p; } }
                v.first().map(|(_, p)| *p).unwrap_or(ETHEREUM)
            }
        }
    }
}
#[derive(Clone, Copy)] #[repr(i32)] pub enum Chain { A, B, C, D }
#[inline(never)] pub fn spec(c: Chain) -> &'static Arc<Spec> { black_box(c); opaque!(); black_box(&*Box::leak(Box::new(unsafe { std::mem::MaybeUninit::<Arc<Spec>>::uninit().assume_init() }))) }
/// Failure of the latest-height read: optional text and an optional borrowed-or-owned name.
pub enum Name { Borrowed(&'static str), Owned(Box<str>) }
pub struct LatestErr { pub text: Option<String>, pub name: Option<Name> }
impl<T> Tx<T> { #[inline(never)] pub fn tip(&self, base: u64) -> Option<u128> { black_box((self, base)); opaque!(); black_box(None) } }
