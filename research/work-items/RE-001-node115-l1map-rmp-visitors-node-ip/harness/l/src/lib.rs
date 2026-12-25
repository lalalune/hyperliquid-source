#![forbid(unsafe_code)]
//! `L1Map<NodeIp, u64>` read from MessagePack: rows arrive as an array of pairs or as a byte string that serde
//! replays as a sequence. The reader sits in its own module (`read`), apart from the map itself.
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::marker::PhantomData;
mod prealloc;
mod read;
use read::Rows;

/// Network address of a node.
#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeIp { Ip(std::net::Ipv4Addr) }

/// Sorted ring up to 64 rows, tree above that.
enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct L1Map<K, V> { store: Store<K, V> }
impl<K: Ord, V> L1Map<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 64 };

    /// Sort rows by key and reject duplicates.
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        Some(Self::from_sorted_rows(rows))
    }

    fn from_sorted_rows(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::RING_ROWS {
            Self { store: Store::Large(rows.into_iter().collect()) }
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self { store: Store::Small(ring) }
        }
    }
    pub fn len(&self) -> usize { match &self.store { Store::Small(r) => r.len(), Store::Large(t) => t.len() } }
}

/// Second user of the row visitor (build device: keeps the visitor methods out of line).
struct Counted<K, V>(PhantomData<(K, V)>);
impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Counted<K, V> {
    type Value = usize;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map") }
    fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<usize, A::Error> { Rows::<K, V>(PhantomData).visit_seq(a).map(|m| m.len()) }
    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<usize, A::Error> { Rows::<K, V>(PhantomData).visit_map(a).map(|m| m.len()) }
}
#[inline(never)]
fn use_it<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>>(b: &'de [u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<L1Map<K, V>>(b));
    let mut d = rmp_serde::Deserializer::from_read_ref(b);
    let _ = std::hint::black_box((&mut d).deserialize_seq(Counted::<K, V>(PhantomData)));
}
pub fn exercise(b: &[u8]) { use_it::<NodeIp, u64>(b); }

#[cfg(test)]
mod tests {
    use super::*;
    /// `[[{"Ip": [10, 0, 0, i]}, i], ...]`
    fn rows(ids: &[u8]) -> Vec<u8> {
        let mut b = vec![0xdc, (ids.len() >> 8) as u8, ids.len() as u8];
        for i in ids {
            b.extend([0x92, 0x81, 0xa2, b'I', b'p', 0x94, 10, 0, 0, 0xcc, *i, 0xcc, *i]);
        }
        b
    }
    #[test]
    fn reads_rows_in_any_order() {
        let ids: Vec<u8> = (0..200).rev().collect();
        for n in [0, 1, 5, 64, 65, 200] {
            assert_eq!(rmp_serde::from_slice::<L1Map<NodeIp, u64>>(&rows(&ids[..n])).unwrap().len(), n);
        }
    }
    #[test]
    fn rejects_a_repeated_key_and_a_byte_string() {
        let e = rmp_serde::from_slice::<L1Map<NodeIp, u64>>(&rows(&[1, 2, 1])).err().unwrap();
        assert!(e.to_string().contains("duplicate key"), "{e}");
        assert!(rmp_serde::from_slice::<L1Map<NodeIp, u64>>(&[0xc4, 1, 7]).is_err());
        assert_eq!(rmp_serde::from_slice::<L1Map<NodeIp, u64>>(&[0xc4, 0]).unwrap().len(), 0);
    }
}
