//! Monomorphisations of serde_json 1.0.154 sequence writers over L1Map-shaped containers.
use serde::{Serialize, Serializer};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;

/// Writes 0x and the digits of bytes, in the shape of the impl-serde 0.4.0 helper.
pub fn to_hex_raw<'a>(out: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out[0] = b'0';
    out[1] = b'x';
    let mut end = 2;
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 || !skip_leading_zero || byte >> 4 != 0 {
            out[end] = DIGITS[usize::from(byte >> 4)];
            end += 1;
        }
        out[end] = DIGITS[usize::from(byte & 15)];
        end += 1;
    }
    std::str::from_utf8(&out[..end]).expect("hexadecimal digits are ASCII")
}
#[inline(never)]
pub fn serialize_raw<S: Serializer>(
    text: &mut [u8],
    bytes: &[u8],
    s: S,
) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        s.serialize_str("0x")
    } else {
        s.serialize_str(to_hex_raw(text, bytes, false))
    }
}

/// Wider digests keep the buffer and digest lengths of serialize_raw runtime arguments.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H256(pub [u8; 32]);
impl Serialize for H256 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 66];
        serialize_raw(&mut slice, &self.0, s)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 42];
        serialize_raw(&mut slice, &self.0, s)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unit;
impl Serialize for Unit {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_unit()
    }
}
/// Twelve-byte date-time that is written through its Display form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp(pub i32, pub u32, pub u32);
impl std::fmt::Display for Stamp {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.0, self.1, self.2)
    }
}
impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
/// Out-of-line payload of N words.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0[0] as usize == N { "a" } else { "b" })
    }
}
/// Out-of-line payload of N half words.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H<const N: usize>(pub [u32; N]);
impl<const N: usize> Serialize for H<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0[0] as usize == N { "a" } else { "b" })
    }
}

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
/// Tree iterator whose step stays out of line, as btree_map::Iter::next does in the node,
/// where many callers share each instance.
pub struct Tree<'a, K, V>(btree_map::Iter<'a, K, V>);
impl<'a, K, V> Iterator for Tree<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

pub enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(Tree<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(it) => it.size_hint(),
            Self::Tree(it) => it.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        match self {
            Self::Ring(r) => Iter::Ring(r.iter()),
            Self::Tree(t) => Iter::Tree(Tree(t.iter())),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

fn emit<T: Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(serde_json::to_vec_pretty(&v));
    let _ = black_box(serde_json::to_vec(&v));
}
#[inline(never)]
fn both<K: Serialize + Ord, V: Serialize>() {
    emit(L1Map::<K, V>::Tree(BTreeMap::new()));
    emit(Vec::<(K, V)>::new());
}
macro_rules! words { ($k:ty; $($n:literal)*) => { $(both::<$k, W<$n>>();)* } }
macro_rules! sizes { ($($k:ty),*) => { $(words!($k; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 32 34 36 40);)* } }
macro_rules! scalars { ($k:ty; $($v:ty)*) => { $(both::<$k, $v>();)* } }
macro_rules! all { ($($k:ty),*) => { $(scalars!($k; bool u8 u16 u32 u64 f64 String Unit H160 Stamp H<1> H<2> H<3> H<9> Option<u64> Option<String> Vec<u64> Vec<H160> Vec<String> Vec<W<4>> Vec<W<1>>);)* } }
fn main() {
    emit(H256([1; 32]));
    sizes!(H160, u64, u32, u16, u8, Unit, String, Stamp, W<4>, W<30>);
    all!(
        H160,
        u64,
        u32,
        u16,
        u8,
        Unit,
        String,
        Stamp,
        bool,
        W<3>,
        W<4>
    );
}
