//! Count of the peers in the shared L1Map that are not in a known set.
use sampler::l1map::L1Map;
use parking_lot::RwLock;
use std::{collections::BTreeSet, hint::black_box, net::Ipv4Addr, sync::Arc};

/// Peer value: 20 bytes, alignment one (layout stand-in; the real type is not established).
pub type Value = [u8; 20];

pub fn unknown_peers(peers: &Arc<RwLock<L1Map<Ipv4Addr, Value>>>, known: &BTreeSet<Ipv4Addr>) -> usize {
    let peers = peers.read();
    let mut n = 0usize;
    for ip in peers.iter().map(|(ip, _)| *ip) {
        if known.contains(&ip) {
            continue;
        }
        n = n.saturating_add(1);
    }
    n
}
pub fn keep() {
    black_box(unknown_peers as *const ());
}
