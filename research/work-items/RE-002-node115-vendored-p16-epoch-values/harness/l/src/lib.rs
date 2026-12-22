//! Serializers of six state records, as the serde derive writes them through rmp-serde and serde_json.
//! `Opaque` and `Gap` hold the place of fields that these functions only pass on by address or skip.
#![forbid(unsafe_code)]
use serde::{ser::Error as _, Serialize, Serializer};
use std::{collections::BTreeSet, hint::black_box};

/// A field whose own `serialize` stays out of line.
#[repr(C, align(8))]
pub struct Opaque<const ID: usize, const N: usize>([u8; N]);
impl<const ID: usize, const N: usize> Serialize for Opaque<ID, N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(self.0[0]) == 255 {
            return Err(S::Error::custom("opaque"));
        }
        s.serialize_u64(black_box(ID as u64))
    }
}
/// Bytes that the serializer never reads.
#[repr(C)]
pub struct Gap<const N: usize>([u8; N]);

/// A 20-byte address written as hexadecimal text, as impl-serde 0.4.0 does.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
#[inline(never)]
fn to_hex_raw<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    let digits = b"0123456789abcdef";
    let skip = skip_leading_zero && bytes[0] < 16;
    v[0] = digits[0];
    v[1] = 120;
    let mut n = 2;
    for b in bytes {
        v[n] = digits[(b >> 4) as usize];
        v[n + 1] = digits[(b & 15) as usize];
        n += 2;
    }
    std::str::from_utf8(&v[skip as usize..n]).unwrap()
}
impl Serialize for User {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        s.serialize_str(to_hex_raw(&mut slice, &self.0, false))
    }
}

/// Block time.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
impl Default for Time {
    fn default() -> Self {
        Time(chrono::DateTime::UNIX_EPOCH.naive_utc())
    }
}
fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

#[derive(Serialize)]
pub struct TimeRecord {
    #[serde(skip_serializing_if = "is_default")]
    pub t: Time,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigSigners {
    pub authorized_users: BTreeSet<User>,
    pub threshold: u64,
}
#[derive(Serialize)]
pub struct NextSliceTwap {
    pub next_slice_time: Time,
    pub user: User,
    pub twap_id: TwapId,
}
#[derive(Serialize)]
pub struct TwapId(pub u64);
#[derive(Serialize)]
pub struct Count(pub u64);
/// Kept in its own module, because the node build does not see its JSON writer inside the caller.
pub mod price {
    #[derive(serde::Serialize)]
    pub struct Price(pub f64);
}
use price::Price;
/// The same type beside its user; one node copy was compiled this way.
#[derive(Serialize)]
pub struct NearPrice(pub f64);
#[derive(Serialize)]
pub struct Volume(pub u64);
#[derive(Serialize)]
pub struct Size(pub u64);
/// Uses two field types under other names, so that their field writers keep the name as an argument.
#[derive(Serialize)]
pub struct Others {
    pub k0: u64,
    pub k1: u64,
    pub k2: u64,
    pub k3: u64,
    pub k4: u64,
    pub k5: u64,
    pub k6: u64,
    pub k7: u64,
    pub k8: u64,
    pub k9: u64,
    pub weight: f64,
    pub ratio: f64,
    pub a: Volume,
    pub b: Volume,
    pub c: Size,
    pub d: Size,
}
include!("records.rs");
pub mod epoch {
    use super::*;
    use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
    #[derive(Serialize)]
    pub struct Round(pub u64);
    pub enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
    pub struct L1Map<K, V> { pub store: Store<K, V> }
    pub enum PairIter<'a, K, V> { Deque(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
    impl<'a, K, V> Iterator for PairIter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self { PairIter::Tree(it) => it.next(), PairIter::Deque(it) => it.next().map(|(k, v)| (k, v)) }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self { PairIter::Deque(it) => it.size_hint(), PairIter::Tree(it) => it.size_hint() }
        }
    }
    impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let it = match &self.store { Store::Large(m) => PairIter::Tree(m.iter()), Store::Small(d) => PairIter::Deque(d.iter()) };
            s.collect_seq(it)
        }
    }
    pub struct V72(pub [u64; 9]);
    pub struct V24(pub [u64; 3]);
    impl Serialize for V72 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self.0[1])) } }
    impl Serialize for V24 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self.0[2])) } }
    #[derive(Serialize)]
    pub struct EpochValues<V> { pub initial_round: Round, pub round_to_val: L1Map<Round, V> }
}


#[inline(never)]
fn run<T: Serialize>(v: &T) -> usize {
    pin::<T, &'static mut rmp_serde::Serializer<Vec<u8>>>();
    pin::<T, &'static mut serde_json::Serializer<&'static mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>>();
    let b = rmp_serde::to_vec_named(v).map(|x| x.len()).unwrap_or(0);
    let c = rmp_serde::to_vec(v).map(|x| x.len()).unwrap_or(0);
    b + c
}
fn pin<T: Serialize, S: Serializer>() {
    black_box(T::serialize::<S> as fn(&T, S) -> Result<S::Ok, S::Error>);
}
#[inline(never)]
fn none<T>() -> Option<T> {
    black_box(None)
}
pub fn exercise_all(_: &[u8]) {
    none::<epoch::EpochValues<epoch::V72>>().iter().for_each(|v| drop(black_box(run(v))));
    none::<epoch::EpochValues<epoch::V24>>().iter().for_each(|v| drop(black_box(run(v))));
    none::<TimeRecord>().iter().for_each(|v| drop(black_box(run(v))));
    none::<MultiSigSigners>().iter().for_each(|v| drop(black_box(run(v))));
    none::<NextSliceTwap>().iter().for_each(|v| drop(black_box(run(v))));
    none::<OrderLimits>().iter().for_each(|v| drop(black_box(run(v))));
    none::<BookFlags>().iter().for_each(|v| drop(black_box(run(v))));
    none::<Others>().iter().for_each(|v| drop(black_box(run(v))));
    none::<PriceStateNear>().iter().for_each(|v| drop(black_box(run(v))));
    none::<PriceState>().iter().for_each(|v| drop(black_box(run(v))));
}
