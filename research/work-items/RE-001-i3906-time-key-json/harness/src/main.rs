//! Time as a serde_json object key, rebuilt for node 115 (0x269ee40). Compiled, never run. MIT.
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use std::fmt;
use std::marker::PhantomData;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub chrono::NaiveDateTime);

pub struct Rows<K, V>(pub Vec<(K, V)>);
impl<'de, K: Deserialize<'de>, V: Deserialize<'de>> Deserialize<'de> for Rows<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct R<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de>, V: Deserialize<'de>> Visitor<'de> for R<K, V> {
            type Value = Rows<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map") }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Rows<K, V>, A::Error> {
                let mut v = Vec::new();
                while let Some(k) = m.next_key::<K>()? { let x = m.next_value::<V>()?; v.push((k, x)); }
                Ok(Rows(v))
            }
        }
        d.deserialize_map(R(PhantomData))
    }
}

pub struct S<K>(PhantomData<K>);
impl<'de, K: Deserialize<'de>> serde::de::DeserializeSeed<'de> for S<K> {
    type Value = K;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<K, D::Error> { K::deserialize(d) }
}
pub struct RowsS<K, V>(pub Vec<(K, V)>);
impl<'de, K: Deserialize<'de>, V: Deserialize<'de>> Deserialize<'de> for RowsS<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct R<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de>, V: Deserialize<'de>> Visitor<'de> for R<K, V> {
            type Value = RowsS<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map") }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<RowsS<K, V>, A::Error> {
                let mut v = Vec::new();
                while let Some(k) = m.next_key_seed(S::<K>(PhantomData))? { let x = m.next_value::<V>()?; v.push((k, x)); }
                Ok(RowsS(v))
            }
        }
        d.deserialize_map(R(PhantomData))
    }
}
macro_rules! r { ($n:ident, $t:ty) => { #[inline(never)] pub fn $n(s: &str) -> Option<$t> { serde_json::from_str(s).ok() } } }
r!(read_a, Rows<Time, u64>);
r!(read_b, RowsS<Time, String>);

r!(read_d, Rows<String, u64>);
r!(read_e, Rows<u64, String>);
r!(read_f, Rows<String, String>);
r!(read_g, Rows<String, Vec<u64>>);

#[inline(never)]
pub fn read_r(s: &[u8]) -> Option<Time> { rmp_serde::from_slice(s).ok() }

fn main() {
    std::hint::black_box(read_r(std::hint::black_box(b"1")));
    let s = std::hint::black_box("{}");
    std::hint::black_box(read_a(s)); std::hint::black_box(read_b(s)); 
    std::hint::black_box(read_d(s)); std::hint::black_box(read_e(s)); std::hint::black_box(read_f(s)); std::hint::black_box(read_g(s));
}
