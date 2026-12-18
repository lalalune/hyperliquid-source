//! RE-007, #115 ReferenceOracle binary fallback only. The field visitors model
//! unsigned byte input. They do not implement successful map or array loads.
#![allow(dead_code)]
use rmp_serde::decode::Error;
use serde::{
    de::{
        value::{SeqAccessDeserializer, SeqDeserializer},
        Visitor,
    },
    Deserialize,
};
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum Map<V, K = u64> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K, V> Default for Map<V, K> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}
impl<'de, K, V> Deserialize<'de> for Map<V, K> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct M<K, V>(std::marker::PhantomData<(K, V)>);
        impl<'de, K, V> Visitor<'de> for M<K, V> {
            type Value = Map<V, K>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a map or a sequence of tuples")
            }
        }
        d.deserialize_any(M(std::marker::PhantomData))
    }
}
#[repr(C)]
pub struct Row {
    map: Map<[u64; 3], [u64; 3]>,
    tail: [u64; 3],
}
pub struct ReferenceOracleConfigs {
    d: [u64; 4],
    kto: Map<[u64; 6]>,
}
impl<'de> Deserialize<'de> for ReferenceOracleConfigs {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Config;
        impl<'de> Visitor<'de> for Config {
            type Value = ReferenceOracleConfigs;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("struct ReferenceOracleConfigs")
            }
            #[inline(always)]
            fn visit_u8<E: serde::de::Error>(self, v: u8) -> Result<Self::Value, E> {
                Err(E::invalid_type(
                    serde::de::Unexpected::Unsigned(v.into()),
                    &self,
                ))
            }
        }
        d.deserialize_any(Config)
    }
}
#[derive(Deserialize)]
pub struct ReferenceOracle {
    ktm: Map<Row, [u64; 2]>,
    utl: Map<u64, [u64; 3]>,
    roc: ReferenceOracleConfigs,
    #[serde(default)]
    pxdg: Map<[u64; 5]>,
}
pub type Bytes<'a> = SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, Error>;
#[inline(never)]
fn oracle(bytes: Bytes) -> Result<ReferenceOracle, Error> {
    ReferenceOracle::deserialize(SeqAccessDeserializer::new(bytes))
}
#[no_mangle]
pub fn caller(bytes: Bytes) -> Result<ReferenceOracle, Error> {
    oracle(bytes)
}
fn main() {
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<[u64; 3], u64> as Iterator>::next as *const (),
    );
    std::hint::black_box(caller as fn(_) -> _);
    std::hint::black_box(
        <Error as serde::de::Error>::invalid_length as fn(usize, &dyn serde::de::Expected) -> Error,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::U8Deserializer;
    use std::mem::{offset_of, size_of};
    fn failure(bytes: &[u8]) -> String {
        let a = oracle(SeqDeserializer::new(bytes.iter().copied()))
            .err()
            .unwrap();
        let mut wire = vec![0xc4, u8::try_from(bytes.len()).unwrap()];
        wire.extend_from_slice(bytes);
        let b = rmp_serde::from_slice::<ReferenceOracle>(&wire)
            .err()
            .unwrap();
        assert_eq!(a.to_string(), b.to_string());
        a.to_string()
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Bytes>(), 24);
        assert_eq!(size_of::<Error>(), 32);
        assert_eq!(size_of::<Result<Map<Row, [u64; 2]>, Error>>(), 40);
        assert_eq!(size_of::<([u64; 2], Row)>(), 72);
        assert_eq!(offset_of!(([u64; 2], Row), 1) + offset_of!(Row, map), 16);
        assert_eq!(size_of::<([u64; 3], [u64; 3])>(), 48);
        assert_eq!(size_of::<([u64; 3], u64)>(), 32);
    }
    #[test]
    fn empty() {
        assert_eq!(
            failure(&[]),
            "invalid length 0, expected struct ReferenceOracle with 4 elements"
        );
    }
    #[test]
    fn all_bytes() {
        for n in 0..=255 {
            let want =
                format!("invalid type: integer `{n}`, expected a map or a sequence of tuples");
            assert_eq!(failure(&[n]), want);
            assert_eq!(failure(&[n, 255, 0, 1]), want);
        }
    }
    #[test]
    fn later_fields() {
        for n in [0, 127, 128, 255] {
            let d = || U8Deserializer::<Error>::new(n);
            assert_eq!(
                Map::<u64, [u64; 3]>::deserialize(d())
                    .err()
                    .unwrap()
                    .to_string(),
                format!("invalid type: integer `{n}`, expected a map or a sequence of tuples")
            );
            assert_eq!(
                ReferenceOracleConfigs::deserialize(d())
                    .err()
                    .unwrap()
                    .to_string(),
                format!("invalid type: integer `{n}`, expected struct ReferenceOracleConfigs")
            );
        }
    }
}
