//! Child snapshot comparison and diagnostic encoder for Linux node #115.
//! Based on the prior MIT latency map, clocked pair and child-status probes.
use base::records::{put, Liner, Writer};
use chrono::{NaiveDateTime, Utc};
use serde::{Serialize, Serializer};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::{fmt, hint::black_box};

pub struct Stamp(pub NaiveDateTime);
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

#[derive(Clone, Copy, Debug, Ord, PartialOrd, Eq, PartialEq)]
pub struct NodeIp(pub std::net::Ipv4Addr);

impl Serialize for NodeIp {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_variant("NodeIp", 0, "Ip", &self.0)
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

// Rust stores the count first. Serde visits the flag first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PeerConnectionStatus {
    pub verified: bool,
    pub connection_count: u64,
}

pub type Members = L1Map<NodeIp, PeerConnectionStatus>;
#[repr(transparent)]
pub struct Report<'a>(pub (&'static str, &'a Members));
impl Serialize for Report<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_borrowed(&self.0)
    }
}

#[inline(never)]
pub fn publish(w: &mut Writer, event: Report<'_>) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), event));
    now
}

#[inline(never)]
pub fn publish_at(liner: &mut Liner, now: NaiveDateTime, event: Report<'_>) {
    put(liner, &now, &(Stamp(now), event));
}

#[inline(never)]
pub fn digits(n: u64, buf: &mut itoa::Buffer) -> &str {
    buf.format(n)
}

#[inline(never)]
pub fn buffer(n: usize) -> Vec<u8> {
    Vec::with_capacity(n)
}

#[inline(never)]
pub fn resize(out: &mut Vec<PeerConnectionStatus>, n: usize) {
    out.resize(
        n,
        PeerConnectionStatus {
            verified: false,
            connection_count: 0,
        },
    )
}

#[inline(never)]
pub fn retain() {
    // A second status consumer keeps decimal conversion shared.

    black_box(write_ip as *const ());
    black_box(publish as *const ());
    black_box(publish_at as *const ());
    black_box(buffer as *const ());
    black_box(digits as *const ());
    black_box(resize as *const ());
    black_box(grow as *const ());
    black_box(same as *const ());
    #[cfg(not(single_status))]
    black_box(PeerConnectionStatus::serialize::<&mut serde_json::Serializer<Vec<u8>>> as *const ());
    black_box(
        std::net::Ipv4Addr::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
    );
    #[cfg(not(ordinary))]
    black_box(serde::ser::format_u8 as *const ());
    black_box(address_text as *const ());
}

#[inline(never)]
pub fn address_text(value: std::net::Ipv4Addr) -> Vec<u8> {
    let mut writer = serde_json::Serializer::new(Vec::with_capacity(17));
    value.serialize(&mut writer).unwrap();
    writer.into_inner()
}

#[inline(never)]
pub fn write_ip(w: &mut Writer, ip: NodeIp) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), ip));
    now
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn length(&self) -> usize {
        match self {
            Self::Ring(r) => r.len(),
            Self::Tree(t) => t.len(),
        }
    }
}

#[inline(never)]
pub fn same(left: &Members, right: &Members) -> bool {
    left.length() == right.length() && same_entries(left.comparison(), right.comparison())
}

#[inline(never)]
fn same_entries(
    left: View<'_, NodeIp, PeerConnectionStatus>,
    right: View<'_, NodeIp, PeerConnectionStatus>,
) -> bool {
    left.0.eq(right.0)
}

#[inline(never)]
pub fn grow(out: &mut Vec<u64>, n: usize) {
    out.resize(n, 0);
}
// Moving these views into the equality walk keeps the two cursor
// constructions separate from the element comparisons.
struct View<'a, K, V>(Iter<'a, K, V>);
impl<K, V> L1Map<K, V> {
    fn comparison(&self) -> View<'_, K, V> {
        View(self.iter())
    }
}
