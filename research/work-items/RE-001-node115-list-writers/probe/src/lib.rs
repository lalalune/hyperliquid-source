//! Values and containers that the list writers share.
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Writes 0x and the digits of `bytes`; the caller supplies the text buffer.
fn hex_text<'a>(text: &'a mut [u8], bytes: &[u8]) -> &'a str {
    text[0] = b'0';
    text[1] = b'x';
    for (index, byte) in bytes.iter().enumerate() {
        text[2 + 2 * index] = DIGITS[usize::from(byte >> 4)];
        text[3 + 2 * index] = DIGITS[usize::from(byte & 15)];
    }
    std::str::from_utf8(&text[..2 + 2 * bytes.len()]).expect("hexadecimal digits are ASCII")
}

#[inline(never)]
fn write_hex<S: Serializer>(text: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(hex_text(text, bytes))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_hex(&mut [0; 42], &self.0, s)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_hex(&mut [0; 66], &self.0, s)
    }
}

/// Decimal text of an amount.
#[inline(never)]
pub fn amount_text(value: f64) -> String {
    format!("{value:.10}")
}

/// Amount that is written as its decimal text.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
pub struct Amount(pub f64);

impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&amount_text(self.0))
    }
}

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

// The two iterators share a module or have one each. Their code is the same: only the number of
// steps between a list writer and the B-tree step changes.
#[cfg(feature = "joined")]
mod joined {
    include!("entries.rs");
    include!("rows.rs");
}
#[cfg(feature = "joined")]
use joined::{Iter, Rows};

#[cfg(not(feature = "joined"))]
mod entries;
#[cfg(not(feature = "joined"))]
mod rows;
#[cfg(not(feature = "joined"))]
use {entries::Iter, rows::Rows};

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Iter::Ring(rows.iter()),
            Self::Tree(rows) => Iter::Tree(rows.iter()),
        })
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

/// Number that is written through its Display text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Shown(pub u64);

impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "#{}", self.0)
    }
}

impl Serialize for Shown {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
