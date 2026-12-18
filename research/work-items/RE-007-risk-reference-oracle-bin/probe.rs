//! RE-007, #115 ReferenceOracle binary fallback only. The field visitors model
//! unsigned byte input. They do not implement successful map or array loads.
#![allow(dead_code)]
use rmp_serde::decode::Error;
use serde::{
    de::{value::SeqDeserializer, Visitor},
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
    map: Map<[u64; 3], [u8; 20]>,
    tail: [u64; 3],
}
#[derive(Deserialize)]
struct ReferenceOracleConfig {
    m: ReferenceOracleMode,
    n: usize,
    #[serde(default = "rate")]
    r: f64,
    #[serde(default)]
    k: bool,
    #[serde(default)]
    c: bool,
}
fn rate() -> f64 {
    0.05
}

#[derive(Deserialize)]
pub struct ReferenceOracleConfigChange {
    m: Option<ReferenceOracleMode>,
    n: Option<usize>,
    r: Option<f64>,
    k: Option<bool>,
    c: Option<bool>,
}
#[derive(Deserialize)]
enum ReferenceOracleMode {
    #[serde(rename = "e")]
    Enable,
    #[serde(rename = "a")]
    Auto,
    #[serde(rename = "d")]
    Disable,
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKey {
    #[serde(rename = "s")]
    Special(SpecialRefOracleKey),
    #[serde(rename = "p")]
    Perp(Perp, OracleKind),
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialRefOracleKey {
    UsdtUsdcPx,
    NativePx,
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Perp(usize);
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(Deserialize)]
pub struct ReferenceOracleConfigs {
    d: ReferenceOracleConfig,
    kto: Map<ReferenceOracleConfigChange, ReferenceOracleKey>,
}
#[derive(Deserialize)]
pub struct ReferenceOracle {
    ktm: Map<Row, ReferenceOracleKey>,
    utl: Map<[u64; 3]>,
    roc: ReferenceOracleConfigs,
    #[serde(default)]
    pxdg: Map<[u64; 4], ReferenceOracleKey>,
}
pub type Bytes<'a> = SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, Error>;
#[no_mangle]
pub fn read(bytes: &[u8]) -> Result<ReferenceOracle, Error> {
    rmp_serde::from_slice::<ReferenceOracle>(bytes)
}
// Retain standalone implementations for shared iterator and length calls.
fn main() {
    #[cfg(outer_iter)]
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<ReferenceOracleKey, Row> as Iterator>::next as *const (),
    );
    #[cfg(nested_iter)]
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<[u8; 20], [u64; 3]> as Iterator>::next as *const (),
    );
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<ReferenceOracleKey, ReferenceOracleConfigChange> as Iterator>::next as *const (),
    );
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<u64, [u64; 3]> as Iterator>::next as *const (),
    );
    std::hint::black_box(read as fn(_) -> _);
    std::hint::black_box(
        <Error as serde::de::Error>::invalid_length as fn(usize, &dyn serde::de::Expected) -> Error,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{SeqAccessDeserializer, U8Deserializer};
    fn oracle(bytes: Bytes) -> Result<ReferenceOracle, Error> {
        ReferenceOracle::deserialize(SeqAccessDeserializer::new(bytes))
    }
    use std::mem::{offset_of, size_of};
    fn failure(bytes: &[u8]) -> String {
        let a = oracle(SeqDeserializer::new(bytes.iter().copied()))
            .err()
            .unwrap();
        let mut wire = vec![0xc4, u8::try_from(bytes.len()).unwrap()];
        wire.extend_from_slice(bytes);
        let b = read(&wire).err().unwrap();
        assert_eq!(a.to_string(), b.to_string());
        a.to_string()
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<ReferenceOracle>(), 152);
        assert_eq!(size_of::<ReferenceOracleConfigs>(), 56);
        assert_eq!(
            size_of::<(ReferenceOracleKey, ReferenceOracleConfigChange)>(),
            56
        );
        assert_eq!(offset_of!(ReferenceOracle, pxdg), 120);
        assert_eq!(size_of::<Bytes>(), 24);
        assert_eq!(size_of::<Error>(), 32);
        assert_eq!(size_of::<Result<Map<Row, ReferenceOracleKey>, Error>>(), 40);
        assert_eq!(size_of::<(ReferenceOracleKey, Row)>(), 72);
        assert_eq!(
            offset_of!((ReferenceOracleKey, Row), 1) + offset_of!(Row, map),
            16
        );
        assert_eq!(size_of::<([u8; 20], [u64; 3])>(), 48);
        assert_eq!(size_of::<(u64, [u64; 3])>(), 32);
    }
    #[test]
    fn wider_binary_markers() {
        for marker in [0xc5, 0xc6] {
            let mut body = vec![marker];
            body.resize(if marker == 0xc5 { 3 } else { 5 }, 0);
            assert_eq!(read(&body).err().unwrap().to_string(), failure(&[]));
            *body.last_mut().unwrap() = 1;
            assert!(matches!(read(&body), Err(Error::InvalidDataRead(_))));
            body.push(255);
            assert_eq!(read(&body).err().unwrap().to_string(), failure(&[255]));
        }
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
                Map::<[u64; 3]>::deserialize(d()).err().unwrap().to_string(),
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
