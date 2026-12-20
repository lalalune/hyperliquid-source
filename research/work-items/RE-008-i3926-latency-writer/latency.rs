//! Clocked latency rows for #115. Derived from the earlier MIT latency.rs and fields.rs.
//! Only local diagnostics are modeled. No upstream filtering is applied here.
use base::records::Writer;
use chrono::{NaiveDateTime, Utc};
use serde::{Serialize, Serializer};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::{fmt, hint::black_box};

pub struct Stamp(NaiveDateTime);
struct Iso<'a>(&'a &'a Stamp);
impl fmt::Display for Iso<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(&self.0 .0, f)
    }
}

impl Serialize for Stamp {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&Iso(&self))
    }
}

/// Two storage forms for the same ordered sequence of distinct peers.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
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
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Ring(r) => Iter::Ring(r.iter()),
            Self::Tree(t) => Iter::Tree(t.iter()),
        }
    }
}

impl<K: Ord + Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return s.collect_seq(self.iter());
        #[cfg(not(ordinary))]
        {
            // Check the order during traversal in diagnostic builds. The
            // release specialization has a zero-sized observer.
            #[cfg(debug_assertions)]
            let mut last: Option<&K> = None;
            s.collect_seq(self.iter().inspect(|&(_key, _)| {
                #[cfg(debug_assertions)]
                {
                    debug_assert!(last.is_none_or(|prev| prev < _key));
                    last = Some(_key);
                }
            }))
        }
    }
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
        s.serialize_str(impl_serde::serialize::to_hex_raw(text, bytes, false))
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

pub struct Ema(pub f64);
impl Serialize for Ema {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return s.serialize_f64(self.0);
        #[cfg(not(ordinary))]
        s.serialize_newtype_struct("Ema", &self.0)
    }
}

// Keep a second width for the slice-based hexadecimal serializer.
#[inline(never)]
pub fn keys(w: &mut Writer, key: [u8; 32]) {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), Wide(key)))
}
struct Wide([u8; 32]);
impl Serialize for Wide {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 66], &self.0, s)
    }
}

#[inline(never)]
pub fn latency(w: &mut Writer, x: L1Map<H160, Ema>) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, x));
    now
}

pub fn retain() {
    black_box(buffer as *const ());
    black_box(latency_at as *const ());
    black_box(keys as *const ());
    black_box(resize_samples as *const ());
    black_box(latency as *const ());
}

#[inline(never)]
pub fn latency_at(liner: &mut base::records::Liner, now: NaiveDateTime, map: L1Map<H160, Ema>) {
    base::records::put(liner, &now, &(Stamp(now), map));
}

#[inline(always)]
fn row<T>(now: chrono::DateTime<Utc>, x: T) -> (Stamp, T) {
    (Stamp(now.naive_utc()), x)
}

#[inline(never)]
pub fn buffer(capacity: usize) -> Vec<u8> {
    Vec::with_capacity(capacity)
}

// Also retain a second allocation layout for the shared reserve routine.
#[inline(never)]
pub fn resize_samples(out: &mut Vec<f64>, count: usize) {
    out.resize(count, 0.0);
}
