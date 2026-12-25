//! Protected data. Only sizes, offsets, alignment, niches and ownership are modeled; `broadcast` is a placeholder.
use sampler::Address;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    net::Ipv4Addr,
    sync::{Arc, LazyLock},
};

/// Forced after a read that waited and held for more than three seconds. Its own module makes it its own codegen unit.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// 0x38-byte state of the outgoing links.
pub struct Links(pub [u64; 7]);
/// 0x68-byte state that begins with a map from a 20-byte address to an IPv4 address.
#[repr(C)]
pub struct Index {
    pub hosts: L1Map<Address, Ipv4Addr>,
    pub rest: [u64; 9],
}

/// Ordered map: a sorted ring, or a tree.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Ring(ring) => {
                let at = ring.binary_search_by(|(k, _)| k.cmp(key));
                at.ok().and_then(|at| ring.get(at)).map(|(_, value)| value)
            }
            L1Map::Tree(tree) => tree.get(key),
        }
    }
}

/// Reader 0x57e7b00: takes the shared frame.
#[inline(never)]
pub fn broadcast(links: &Links, frame: Arc<Vec<u8>>) {
    black_box((links, frame));
    assert!(black_box(true));
}
