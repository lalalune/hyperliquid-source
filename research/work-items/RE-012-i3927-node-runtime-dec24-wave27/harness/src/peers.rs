//! Count of recorded peer addresses that are not in a given set (0x4fabf60).
use base::L1Map;
use parking_lot::RwLock;
use std::{collections::BTreeSet, net::Ipv4Addr, sync::Arc};

/// Stand-in for the owner: #115 reads one shared map through the first field. Names are ours.
pub struct Conns {
    pub map: Arc<RwLock<L1Map<Ipv4Addr, [u64; 2]>>>,
}

impl Conns {
    /// Rows of the map whose address is not in `skip`.
    #[inline(never)]
    pub fn count_except(&self, skip: &BTreeSet<Ipv4Addr>) -> usize {
        let mut n = 0usize;
        let skipped = |ip: Ipv4Addr| skip.contains(&ip);
        for (ip, _) in self.map.read().iter() {
            if !skipped(*ip) {
                n = n.saturating_add(1);
            }
        }
        n
    }
}

/// Harness only: another reader, so that the B-tree step has more than one caller.
#[inline(never)]
pub fn show(map: &L1Map<Ipv4Addr, [u64; 2]>, out: &mut Vec<String>) {
    for (ip, v) in map.iter() {
        out.push(format!("{ip} {v:?}"));
    }
    for (ip, v) in map.iter() {
        out.push(format!("{v:?}{ip}"));
    }
}
