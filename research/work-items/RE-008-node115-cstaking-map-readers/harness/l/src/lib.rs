//! Readers of the staking state from MessagePack and JSON. Only the machine code is compared; no function here is run.
#![allow(dead_code)]
#![recursion_limit = "512"]
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box as bb;
pub mod types;
use types::*;
macro_rules! r10 { ($e:expr) => {{ $e;$e;$e;$e;$e;$e;$e;$e;$e;$e; }} }
macro_rules! r100 { ($e:expr) => { { r10!({ r10!($e); }); } } }

/// Build device: a unit of code that only moves the codegen-unit partition.
#[cfg(feature = "f0")] pub mod fill0 { pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
/// Build device: a unit of code that only moves the codegen-unit partition.
#[cfg(feature = "f1")] pub mod fill1 { pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
/// Build device: a unit of code that only moves the codegen-unit partition.
#[cfg(feature = "f2")] pub mod fill2 { pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
/// Build device: a unit of code that only moves the codegen-unit partition.
#[cfg(feature = "f3")] pub mod fill3 { pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
/// Build device: a unit of code that only moves the codegen-unit partition.
#[cfg(feature = "f4")] pub mod fill4 { pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
/// Build device: a unit of code that only moves the codegen-unit partition.
#[cfg(feature = "f5")] pub mod fill5 { pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
/// Build device: a unit of code that only moves the codegen-unit partition.
#[cfg(feature = "f6")] pub mod fill6 { pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
/// Build device: a unit of code that only moves the codegen-unit partition.
#[cfg(feature = "f7")] pub mod fill7 { pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }

/// Build device: iterate a map by value, as the state transitions of the node do with some of its maps.
#[inline(never)] pub fn walk<K, V>(m: BTreeMap<K, V>) { for row in m { bb(row); } }
#[inline(never)] pub fn walk_set<K>(m: BTreeSet<K>) { for key in m { bb(key); } }
fn read<'a, T: serde::Deserialize<'a>>(b: &'a [u8]) { let _ = bb(rmp_serde::from_slice::<T>(b)); }
fn read_json<'a, T: serde::Deserialize<'a>>(b: &'a [u8]) { let _ = bb(serde_json::from_str::<T>(std::str::from_utf8(b).unwrap_or(""))); }
/// Build device: weight for the unit of a self type. The statements compile to nothing.
pub mod weight {
    macro_rules! x8 { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
    pub struct Mark;
    pub trait Weight { fn weight(self, x: u64) -> u64; }
    macro_rules! on { ($($c:literal $t:ty),*) => { $(#[cfg(feature = $c)] impl Weight for $t { #[inline(never)] fn weight(self, x: u64) -> u64 { let mut x = x; x8! { x8! { x8! { x8! { x ^= 1; x ^= 1; x ^= 1; } } } } x } })* } }
    on!("o0" Option<Mark>, "o1" std::collections::BTreeMap<u8, Mark>, "o2" std::collections::VecDeque<Mark>, "o3" std::collections::BTreeSet<Mark>, "o4" Vec<Mark>);
}
/// The second copy of the MessagePack reader hands the address of an `io::Error` to its drop, the first its word. A use of the
/// drop's address in the reader's own unit (a method goes into the unit of its self type) gives the former.
#[cfg(feature = "a0")] pub mod by_address {
    pub trait IoDrop { fn address<T>() -> unsafe fn(*mut std::io::Error); }
    impl IoDrop for rmp_serde::decode::ReadRefReader<'static, [u8]> {
        #[inline(never)] fn address<T>() -> unsafe fn(*mut std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); std::hint::black_box(core::ptr::drop_in_place::<std::io::Error>) }
    }
    pub fn keep() { std::hint::black_box(<rmp_serde::decode::ReadRefReader<'static, [u8]> as IoDrop>::address::<u8>()); }
}
/// Extra users of the drop of `io::Error` in the unit of the JSON reader.
#[cfg(feature = "a1")] pub mod json_unit {
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    pub trait KeepIoDrop { fn one<T>(&mut self, e: std::io::Error); fn two<T>(&mut self, e: [std::io::Error; 2]); }
    impl KeepIoDrop for Reader {
        #[inline(never)] fn one<T>(&mut self, e: std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
        #[inline(never)] fn two<T>(&mut self, e: [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
    }
    pub fn keep() { std::hint::black_box([<Reader as KeepIoDrop>::one::<u8> as *const (), <Reader as KeepIoDrop>::two::<u8> as *const ()]); }
}
/// Reaches every compared function; never run.
pub fn readers(b: &[u8]) {
    read::<CStaking>(b);
    #[cfg(feature = "j0")] read_json::<CStaking>(b);
    #[cfg(feature = "u0")] read::<Option<CStaking>>(b);
    #[cfg(feature = "u1")] read::<(CStaking, CStaking)>(b);
    #[cfg(feature = "u2")] read::<Vec<CStaking>>(b);
    #[cfg(feature = "j1")] read_json::<Option<CStaking>>(b);
    #[cfg(feature = "j2")] read_json::<(CStaking, CStaking)>(b);
    #[cfg(feature = "j3")] read_json::<Vec<CStaking>>(b);
    #[cfg(feature = "w0")] walk_set::<CValidator>(bb(Default::default()));
    #[cfg(feature = "w1")] walk_set::<User>(bb(Default::default()));
    #[cfg(feature = "w2")] walk_set::<NodeIp>(bb(Default::default()));
    #[cfg(feature = "w3")] walk_set::<CSigner>(bb(Default::default()));
    #[cfg(feature = "w4")] walk::<CValidator, CValidatorProfile>(bb(Default::default()));
    #[cfg(feature = "w5")] walk::<Hash32, Proposal>(bb(Default::default()));
    #[cfg(feature = "w6")] walk::<CSigner, Time>(bb(Default::default()));
    #[cfg(feature = "w7")] walk::<CSigner, RetiredSigner>(bb(Default::default()));
    #[cfg(feature = "w8")] walk::<CValidator, Wei>(bb(Default::default()));
    #[cfg(feature = "w9")] walk::<User, StakingUserState>(bb(Default::default()));
    #[cfg(feature = "w10")] walk::<CValidator, CValidatorState>(bb(Default::default()));
    #[cfg(feature = "w11")] walk::<Time, Vec<Withdrawal>>(bb(Default::default()));
    #[cfg(feature = "w12")] walk::<User, TotalWithdrawal>(bb(Default::default()));
    #[cfg(feature = "w13")] walk::<CValidator, Stake>(bb(Default::default()));
    #[cfg(feature = "w14")] walk::<Round, CValidatorStakes>(bb(Default::default()));
    #[cfg(feature = "w15")] walk::<Round, BTreeSet<CSigner>>(bb(Default::default()));
    #[cfg(feature = "w16")] walk::<User, L1Map<User, UserDelegation>>(bb(Default::default()));
    #[cfg(feature = "w17")] walk::<User, ValidatorState>(bb(Default::default()));
    #[cfg(feature = "w18")] walk::<User, UserDelegation>(bb(Default::default()));
    #[cfg(feature = "w19")] walk::<User, EpochDelegation>(bb(Default::default()));
    #[cfg(feature = "w20")] walk::<User, Vote>(bb(Default::default()));
    #[cfg(feature = "w21")] walk::<H160, Time>(bb(Default::default()));
    #[cfg(feature = "f0")] fill0::fill(bb(1));
    #[cfg(feature = "f1")] fill1::fill(bb(1));
    #[cfg(feature = "f2")] fill2::fill(bb(1));
    #[cfg(feature = "f3")] fill3::fill(bb(1));
    #[cfg(feature = "f4")] fill4::fill(bb(1));
    #[cfg(feature = "f5")] fill5::fill(bb(1));
    #[cfg(feature = "f6")] fill6::fill(bb(1));
    #[cfg(feature = "f7")] fill7::fill(bb(1));
    #[cfg(feature = "a0")] by_address::keep();
    #[cfg(feature = "a1")] json_unit::keep();
    #[cfg(feature = "o0")] bb(weight::Weight::weight(Some(weight::Mark), bb(1)));
    #[cfg(feature = "o1")] bb(weight::Weight::weight(BTreeMap::<u8, weight::Mark>::new(), bb(1)));
    #[cfg(feature = "o2")] bb(weight::Weight::weight(std::collections::VecDeque::<weight::Mark>::new(), bb(1)));
    #[cfg(feature = "o3")] bb(weight::Weight::weight(BTreeSet::<weight::Mark>::new(), bb(1)));
    #[cfg(feature = "o4")] bb(weight::Weight::weight(Vec::<weight::Mark>::new(), bb(1)));
}
