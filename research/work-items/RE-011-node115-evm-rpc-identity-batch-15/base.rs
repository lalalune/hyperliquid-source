#![forbid(unsafe_code)]
#![allow(dead_code, unreachable_code)]
use std::{collections::HashMap, hint::black_box};
#[macro_export]
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; $crate::opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}
macro_rules! clean { ($t:ident) => { impl<T> Drop for $t<T> { fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } black_box(self); } } }; }
/// 0x1e0 bytes, 16-byte option tag as niche.
pub struct Request<T = ()>(Option<u128>, [u128; 28], [T; 0]);
clean!(Request);
/// 0xc0 bytes.
pub struct Account<T = ()>([u64; 24], [T; 0]);
clean!(Account);
#[derive(Clone, Copy)]
pub struct Seed(u64);
impl std::hash::BuildHasher for Seed { type Hasher = std::hash::DefaultHasher; fn build_hasher(&self) -> Self::Hasher { Default::default() } }
pub type Overrides = HashMap<[u8; 20], Account, Seed>;

pub enum Api {
    V0([u128; 5]), V1(u8), V2, V3, V4(std::cell::Cell<u8>), V5, V6, V7, V8, V9, V10,
    V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21(String), V22, V23, V24,
    V25, V26, V27(String), V28, V29(String), V30(String), V31(u64, String), V32,
    V33, V34, V35, V36(Box<dyn Send>),
}
pub enum Nested { First(u64), Second(u64, u64, u64) }
pub enum Detail { Nested(Nested), Opaque(anyhow::Error), Text(String), Other(String) }
pub enum Error { Api(Api), MissingRequestIp, RateLimited, Detail(Detail) }
impl From<anyhow::Error> for Error { fn from(e: anyhow::Error) -> Self { Error::Detail(Detail::Opaque(e)) } }

/// 0x38 bytes, tags 0..=2.
pub enum Reply { A([u64; 6]), B([u64; 6]), C }
impl From<Error> for Reply { #[inline(never)] fn from(e: Error) -> Self { black_box(&e); opaque!(); black_box(Reply::C) } }
impl From<Api> for Reply { #[inline(never)] fn from(e: Api) -> Self { black_box(&e); opaque!(); black_box(Reply::C) } }
#[inline(never)]
pub fn seconds(t: f64) -> std::time::Duration { std::time::Duration::from_secs_f64(t) }

/// Exit that is only known never to be taken after inlining.
#[inline]
pub fn early<T>() -> Option<T> { None }

/// 40 bytes, one-byte tag.
pub enum BlockId { Hash([u8; 32], bool), Number(u64, u64), Latest }
