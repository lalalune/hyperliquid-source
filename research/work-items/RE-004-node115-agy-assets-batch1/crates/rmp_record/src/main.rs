// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct At(pub [u32; 3]);
impl fmt::Display for At {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}-{}", self.0[0], self.0[1], self.0[2])
    }
}
impl Serialize for At {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&&self)
    }
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(None)?;
        match self {
            L1Map::Small(d) => {
                for (k, v) in d {
                    m.serialize_entry(k, v)?;
                }
            }
            L1Map::Large(b) => {
                for (k, v) in b {
                    m.serialize_entry(k, v)?;
                }
            }
        }
        m.end()
    }
}

#[derive(Serialize)]
pub struct Target4d7bc00 {
    #[serde(rename = "at")]
    pub at: At,
    #[serde(rename = "ndo")]
    pub ndo: u64,
    #[serde(rename = "vnm")]
    pub vnm: String,
    #[serde(rename = "a")]
    pub a: bool,
    #[serde(rename = "sd")]
    pub sd: L1Map<u64, u64>,
}

#[derive(Serialize)]
pub struct ExtraBool1 {
    pub a: bool,
    pub b: bool,
    pub c: u64,
    pub d: String,
}
#[derive(Serialize)]
pub struct ExtraBool2 {
    pub x: u64,
    pub y: bool,
    pub z: bool,
}

#[derive(Serialize)]
pub struct Root {
    pub m1: L1Map<u64, Target4d7bc00>,
    pub m2: L1Map<u64, ExtraBool1>,
    pub m3: L1Map<u64, ExtraBool2>,
}

#[inline(never)]
fn save(r: &Root) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(r)
}
#[inline(never)]
fn grow8(v: &mut Vec<u64>, x: u64) {
    v.push(x);
    v.extend_from_slice(&[x, x + 1]);
}
#[inline(never)]
fn grow32(v: &mut Vec<[u8; 32]>, x: [u8; 32]) {
    v.push(x);
    v.extend_from_slice(&[x, x]);
}

fn main() {
    black_box(save as fn(&Root) -> _);
    black_box(grow8 as fn(&mut _, _));
    black_box(grow32 as fn(&mut _, _));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_named_msgpack_roundtrip() {
        assert_eq!(std::mem::offset_of!(Target4d7bc00, vnm), 0x00);
        assert_eq!(std::mem::offset_of!(Target4d7bc00, sd), 0x18);
        assert_eq!(std::mem::offset_of!(Target4d7bc00, ndo), 0x38);
        assert_eq!(std::mem::offset_of!(Target4d7bc00, at), 0x40);
        assert_eq!(std::mem::offset_of!(Target4d7bc00, a), 0x4c);

        let mut sd = VecDeque::new();
        sd.push_back((7u64, 99u64));
        let rec = Target4d7bc00 {
            at: At([1, 2, 3]),
            ndo: 42,
            vnm: "vault-a".to_string(),
            a: true,
            sd: L1Map::Small(sd),
        };
        let mut m1 = VecDeque::new();
        m1.push_back((1u64, rec));
        let root = Root {
            m1: L1Map::Small(m1),
            m2: L1Map::Small(VecDeque::new()),
            m3: L1Map::Small(VecDeque::new()),
        };
        let bytes = save(&root).expect("serialize");
        // Verify named msgpack keys appear in encoded buffer
        for key in [b"at".as_slice(), b"ndo", b"vnm", b"sd", b"1-2-3", b"vault-a"] {
            assert!(bytes.windows(key.len()).any(|w| w == key), "missing key {:?}", key);
        }
    }
}
