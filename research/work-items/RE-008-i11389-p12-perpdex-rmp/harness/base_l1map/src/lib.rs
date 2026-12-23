#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

pub enum Either<L, R> {
    Left(L),
    Right(R),
}

impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(l) => l.next(),
            Self::Right(r) => r.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Left(l) => l.size_hint(),
            Self::Right(r) => r.size_hint(),
        }
    }
}

pub struct Rows<I>(I);
impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match self {
            Self::Ring(rows) => rows.len(),
            Self::Tree(rows) => rows.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Either::Left(rows.iter().map(|(k, v)| (k, v))),
            Self::Tree(rows) => Either::Right(rows.iter()),
        })
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[inline(never)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);

impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 66];
        serializer.serialize_str(to_hex_raw(&mut text, &self.0, false))
    }
}
