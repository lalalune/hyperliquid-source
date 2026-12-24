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
macro_rules! errs { ($($v:ident),*) => { #[repr(align(16))] pub enum StoreErr { Payload([u8; 80]), StringPayload(String), $($v,)* E39(E32) } }; }
errs!(E02, E03, E04, E05, E06, E07, E08, E09, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32x, E33, E34, E35, E36, E37, E38);
impl From<E32> for StoreErr { fn from(e: E32) -> Self { Self::E39(e) } }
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
#[repr(C)]
pub struct Output { fee: Option<u128>, fields: [u64; 7], logs: Text, tail: [u64; 56] }
const _: () = { assert!(size_of::<Output>() == 576 && size_of::<Reply>() == 56 && size_of::<Tx>() == 336 && size_of::<Receipt>() == 40 && size_of::<ABlock>() == 0x378 && size_of::<Block>() == 0x3e0 && size_of::<Sys>() == 0x120 && size_of::<Calls>() == 0x38 && size_of::<Store>() == 0x78); };

pub struct Meta { pub base_fee: Option<u64>, pub excess: Option<u64>, pub tx_hash: [u8; 32], pub index: u64, pub block_hash: [u8; 32], pub number: u64, pub time: u64 }
impl<T> Tx<T> { pub fn hash(&self) -> &[u8; 32] { black_box(self); opaque!(); black_box(&[0; 32]) } }
