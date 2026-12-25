#![allow(dead_code)]
#![recursion_limit = "512"]
pub mod l1;
pub mod prealloc;
pub mod ids;
use ids::*;
use l1::{L1Map, Rows};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use std::{ fmt, hint::black_box, marker::PhantomData, mem::{size_of, ManuallyDrop, MaybeUninit}};

/// Stand-in body for a decoder that stays out of line.
#[inline(always)]
fn small<'de, T, D: Deserializer<'de>>(id: u32, d: D) -> Result<T, D::Error> {
    let (mut d, mut out) = (ManuallyDrop::new(d), MaybeUninit::uninit());
    black_box((id, &mut d as *mut _, out.as_mut_ptr()));
    unsafe { out.assume_init() }
}
/// Decoder of a named struct: the record reader is opaque, the call keeps its name and field table.
#[inline(always)]
fn big<'de, T, D: Deserializer<'de>>(id: u32, d: D) -> Result<T, D::Error> {
    record::<T, D>(d, "Row", &["a", "b", "c"], PhantomData, id)
}
#[inline(never)]
fn record<'de, T, D: Deserializer<'de>>(d: D, _name: &'static str, _fields: &'static [&'static str], _v: PhantomData<T>, id: u32) -> Result<T, D::Error> {
    small(id, d)
}
struct Opaque<T>(u32, PhantomData<T>);
impl<'de, T> Visitor<'de> for Opaque<T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct Row") }
    #[inline(never)]
    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<T, A::Error> {
        let (mut d, mut out) = (ManuallyDrop::new(a), MaybeUninit::uninit());
        black_box((self.0, &mut d as *mut _, out.as_mut_ptr()));
        unsafe { out.assume_init() }
    }
    #[inline(never)]
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, a: A) -> Result<T, A::Error> {
        let (mut d, mut out) = (ManuallyDrop::new(a), MaybeUninit::uninit());
        black_box((self.0, &mut d as *mut _, out.as_mut_ptr()));
        unsafe { out.assume_init() }
    }
}
/// Key and value stand-ins around a payload layout. Three decoder shapes: an opaque call, a named record, and a key.
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct K<T>(pub T);
pub struct S<T>(pub T);
pub struct R<T, const M: u8 = 0>(pub T);
impl<'de, T> Deserialize<'de> for K<T> { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { small(size_of::<T>() as u32, d) } }
impl<'de, T> Deserialize<'de> for S<T> { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { small(size_of::<T>() as u32, d) } }
impl<'de, T, const M: u8> Deserialize<'de> for R<T, M> { #[inline(always)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { big(size_of::<T>() as u32, d) } }
pub type A20 = K<[u8; 20]>;
#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct User(pub Address);
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct Date(pub std::num::NonZeroI32, pub u32, pub u32);
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub enum Choice { A([u8; 20]), B([u8; 20]), C }
/// Declaration order is memory order.
#[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct Pair<A, B>(pub A, pub B);
/// Decoders that go straight to one reader method: the method, not the value decoder, is the call in the map reader.
macro_rules! via { ($($name:ident $m:ident)*) => { $(
    pub struct $name<T>(pub T);
    impl<'de, T> Deserialize<'de> for $name<T> {
        #[inline(always)]
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.$m(Opaque::<Self>(size_of::<T>() as u32, PhantomData)) }
    }
)* } }
via!(Ta deserialize_any Ts deserialize_seq);
#[derive(serde::Deserialize)] pub enum E1 { A(H160), B(H160), C }
#[derive(serde::Deserialize)] pub enum E2 { A(u64), B(u64) }
#[derive(serde::Deserialize)] pub enum E3 { A, B, C }
/// Fields in declaration order.
#[repr(C)] pub struct C<A, B = (), C1 = (), D1 = (), E = (), F = (), G = ()>(pub A, pub B, pub C1, pub D1, pub E, pub F, pub G);
/// A payload with or without one more word.
pub enum With<A> { More(A, u64), Plain(A) }
/// A value with its own out-of-line destructor.
pub struct D<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for D<N> { #[inline(never)] fn drop(&mut self) { black_box(self); } }
struct Extra<V, const M: u8>(PhantomData<V>);
/// Second users of a row: M bit 0 keeps values undropped, bit 1 drops whole rows.
#[inline(always)]
fn used<V, const M: u8>(v: V) { if M & 1 == 1 { black_box(ManuallyDrop::new(v)); } else { black_box(v); } }
#[inline(never)]
fn rowdrop<K, V>(p: &mut Option<(K, V)>, q: &mut Option<(K, V)>) { *p = None; black_box(&p); *q = None; black_box(&q); }
impl<'de, V: Deserialize<'de>, const M: u8> Visitor<'de> for Extra<V, M> {
    type Value = u64;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("x") }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<u64, A::Error> {
        used::<_, M>(a.next_value::<V>()?); used::<_, M>(a.next_value::<V>()?); Ok(0)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<u64, A::Error> {
        used::<_, M>(a.next_element::<V>()?); used::<_, M>(a.next_element::<V>()?); Ok(0)
    }
}
#[inline(never)]
fn run1<'de, K: Ord + Deserialize<'de>, V: Deserialize<'de>, const M: u8>(s: &'de str) {
    macro_rules! go { ($mk:expr) => {{
        let mut d = $mk; let _ = black_box((&mut d).deserialize_map(Rows::<K, V>(PhantomData)));
        let _ = black_box((&mut d).deserialize_seq(Rows::<K, V>(PhantomData)));
        let _ = black_box((&mut d).deserialize_map(Extra::<V, M>(PhantomData)));
        let _ = black_box((&mut d).deserialize_seq(Extra::<V, M>(PhantomData)));
        let _ = black_box(L1Map::<K, V>::deserialize(&mut d));
    }} }
    go!(serde_json::Deserializer::from_str(s));
}
#[derive(serde::Deserialize)] #[serde(untagged)] #[serde(bound = "K: Ord + Deserialize<'de>, V: Deserialize<'de>")]
pub enum Un<K, V> { A(L1Map<K, V>), B(u64) }
#[derive(serde::Deserialize)] #[serde(tag = "t", content = "c")] #[serde(bound = "K: Ord + Deserialize<'de>, V: Deserialize<'de>")]
pub enum Adj<K, V> { A(L1Map<K, V>), B(u64) }
#[inline(never)]
fn rmp1<'de, K: Ord + Deserialize<'de>, V: Deserialize<'de>, const M: u8>(s: &'de str) {
    let mut d = rmp_serde::Deserializer::from_read_ref(s.as_bytes());
    let _ = black_box((&mut d).deserialize_map(Rows::<K, V>(PhantomData)));
    let _ = black_box((&mut d).deserialize_seq(Rows::<K, V>(PhantomData)));
    let _ = black_box((&mut d).deserialize_map(Extra::<V, M>(PhantomData)));
    let _ = black_box((&mut d).deserialize_seq(Extra::<V, M>(PhantomData)));
    let _ = black_box(L1Map::<K, V>::deserialize(&mut d));
}
#[inline(never)]
fn cont<'de, K: Ord + Deserialize<'de>, V: Deserialize<'de>, const M: u8>(s: &'de str) {
    let _ = black_box(serde_json::from_str::<Un<K, V>>(s));
    let _ = black_box(serde_json::from_str::<Adj<K, V>>(s));
    let _ = black_box(rmp_serde::from_slice::<Un<K, V>>(s.as_bytes()));
    let _ = black_box(rmp_serde::from_slice::<Adj<K, V>>(s.as_bytes()));
}
fn all3<K: Ord + for<'a> Deserialize<'a>, V: for<'a> Deserialize<'a>, const M: u8>(s: &str) { if M & 2 == 2 { rowdrop::<K, V>(black_box(&mut None), black_box(&mut None)); } run1::<K, V, M>(s); rmp1::<K, V, M>(s); cont::<K, V, M>(s); }
#[inline(never)]
fn rd1<K: Ord + for<'a> Deserialize<'a>, V: for<'a> Deserialize<'a>, const M: u8>(s: &str) {
    use std::{fs::File, io::{BufReader, Cursor}};
    macro_rules! go { ($d:expr) => {{ let mut d = $d;
        let _ = black_box((&mut d).deserialize_map(Rows::<K, V>(PhantomData)));
        let _ = black_box((&mut d).deserialize_seq(Rows::<K, V>(PhantomData)));
        let _ = black_box((&mut d).deserialize_map(Extra::<V, M>(PhantomData)));
        let _ = black_box((&mut d).deserialize_seq(Extra::<V, M>(PhantomData)));
        let _ = black_box(L1Map::<K, V>::deserialize(&mut d));
    }} }
    go!(serde_json::Deserializer::from_slice(s.as_bytes()));
    go!(rmp_serde::Deserializer::new(Cursor::new(s.as_bytes())));
    if let Ok(f) = File::open(s) { go!(serde_json::Deserializer::from_reader(BufReader::new(f))); }
    if let Ok(f) = File::open(s) { go!(rmp_serde::Deserializer::new(BufReader::new(f))); }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
        let _ = black_box(L1Map::<K, V>::deserialize(&v));
        let _ = black_box((&v).deserialize_map(Extra::<V, M>(PhantomData)));
        let _ = black_box(L1Map::<K, V>::deserialize(v.clone()));
        let _ = black_box(v.deserialize_map(Extra::<V, M>(PhantomData)));
    }
}
fn wide<K: Ord + for<'a> Deserialize<'a>, V: for<'a> Deserialize<'a>, const M: u8>(s: &str) { all3::<K, V, M>(s); rd1::<K, V, M>(s); }
#[cfg(not(feature = "second"))]
include!("combos.rs");
/// Rows whose values are only ever dropped as part of a row.
#[cfg(feature = "second")]
include!("combos2.rs");
