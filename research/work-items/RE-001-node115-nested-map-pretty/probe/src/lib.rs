// Adapted from RE-002-node115-json-l1map-pair-seq and RE-002-node115-trading-state-encoders (MIT).
//! RE-001 probe (MIT) for node #115: serde_json PrettyFormatter collect_seq over the
//! (&key, &value) pairs of a compact-ring or B-tree map, and over nested maps.
//! Types with numeric names are layout stand-ins and do not name the original payloads.
use serde::{Serialize, Serializer};

// Hex writer: to_hex_raw and serialize_raw follow impl-serde 0.4.0 (MIT/Apache-2.0, Parity
// Technologies). The node keeps serialize_raw out of line with to_hex_raw inlined into it.
static CHARS: &[u8] = b"0123456789abcdef";
fn to_hex_raw<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    assert!(v.len() > 1 + bytes.len() * 2);
    v[0] = b'0';
    v[1] = b'x';
    let mut idx = 2;
    let first_nibble = bytes[0] >> 4;
    if first_nibble != 0 || !skip_leading_zero {
        v[idx] = CHARS[first_nibble as usize];
        idx += 1;
    }
    v[idx] = CHARS[(bytes[0] & 0xf) as usize];
    idx += 1;
    for &byte in bytes.iter().skip(1) {
        v[idx] = CHARS[(byte >> 4) as usize];
        v[idx + 1] = CHARS[(byte & 0xf) as usize];
        idx += 2;
    }
    // SAFETY: every written byte is ASCII.
    unsafe { core::str::from_utf8_unchecked(&v[0..idx]) }
}
#[inline(never)]
pub fn serialize_raw<S: Serializer>(
    slice: &mut [u8],
    bytes: &[u8],
    s: S,
) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        s.serialize_str("0x")
    } else {
        s.serialize_str(to_hex_raw(slice, bytes, false))
    }
}
/// 20-byte (address) and 32-byte (hash) keys, written as 0x hex.
pub struct A20(pub [u8; 20]);
pub struct A32(pub [u8; 32]);
impl Serialize for A20 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 42], &self.0, s)
    }
}
impl Serialize for A32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 66], &self.0, s)
    }
}
#[derive(Serialize)]
pub struct N64(pub u64);
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(s)
    }
}
mod l1_map {
    //! `base/src/l1_map`: a sorted ring while small and a tree when large, written as pairs.
    use serde::{Serialize, Serializer};
    use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K, V> Default for L1Map<K, V> {
        fn default() -> Self {
            Self::Small(VecDeque::new())
        }
    }
    pub struct Iter<'a, K, V> {
        entries: Entries<'a, K, V>,
    }
    enum Entries<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Entries<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
                Entries::Large(e) => tree_next(e),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Entries::Small(e) => e.size_hint(),
                Entries::Large(e) => e.size_hint(),
            }
        }
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            self.entries.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.entries.size_hint()
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn len(&self) -> usize {
            match self {
                L1Map::Small(e) => e.len(),
                L1Map::Large(e) => e.len(),
            }
        }
        pub fn iter(&self) -> Iter<'_, K, V> {
            Iter {
                entries: match self {
                    L1Map::Small(e) => Entries::Small(e.iter()),
                    L1Map::Large(e) => Entries::Large(e.iter()),
                },
            }
        }
    }
    impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
        #[inline(never)]
        fn eq(&self, other: &Self) -> bool {
            self.len() == other.len() && self.iter().eq(other.iter())
        }
    }
    impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(self.iter())
        }
    }
    #[inline(never)]
    fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        t.next()
    }
}
use l1_map::{Iter, L1Map};
type Pretty<'a, 'b> =
    &'a mut serde_json::Serializer<&'b mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;
type Compact<'a, 'b> = &'a mut serde_json::Serializer<&'b mut Vec<u8>>;
// The compact writers are not compared. They give the itoa and string helpers the second set of
// callers without which LLVM inlines them into the pretty writers.
macro_rules! compact { ($($n:ident: $k:ty, $v:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Compact<'_, '_>, it: Iter<'_, $k, $v>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }
macro_rules! pairs { ($($n:ident: $k:ty, $v:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Pretty<'_, '_>, it: Iter<'_, $k, $v>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }

type Word = std::num::NonZeroU64;
pairs! {
    inner16: Word, Word; nested16: A20, L1Map<Word, Word>;
    inner48: A20, W<3>; nested48: A20, L1Map<A20, W<3>>;
    inner112: Key, W<13>; nested112: A20, L1Map<Key, W<13>>;
    inner96: N64, W<11>; nested96: A20, L1Map<N64, W<11>>;
    big: A32, W<9>;
}
compact! {
    ci16: Word, Word; cn16: A20, L1Map<Word, Word>;
    ci48: A20, W<3>; cn48: A20, L1Map<A20, W<3>>;
    ci112: Key, W<13>; cn112: A20, L1Map<Key, W<13>>;
    ci96: N64, W<11>; cn96: A20, L1Map<N64, W<11>>;
    cbig: A32, W<9>;
}

pub struct Key(pub u64);
impl Serialize for Key {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_key(s, self.0)
    }
}
#[inline(never)]
fn write_key<S: Serializer>(s: S, key: u64) -> Result<S::Ok, S::Error> {
    s.serialize_u64(key)
}
