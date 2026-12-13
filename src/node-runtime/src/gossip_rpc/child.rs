//! The child-peer snapshot shared by the Peers reply and the hourly log.
use super::{Arc, GossipRpc, Ipv4Addr, Mutex, PeerEntry, RwLock};
use crate::gossip_config::RootNodeIp;
use node115_base::{daily_liner::DailyLiner, l1_map::L1Map, time::NaiveDateTime};
use serde::{Serialize, Serializer};
use std::time::Duration;

mod verification;
pub(crate) use verification::ChildConnections;
pub use verification::{ChildPeerChecks, GossipConnectionLog};

/// The JSON field names at 0x4fac950 identify the flag and integer in
/// the transport's PeerEntry. A verified peer need not be a validator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PeerConnectionStatus {
    pub verified: bool,
    pub connection_count: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ChildPeerStatuses(L1Map<RootNodeIp, PeerConnectionStatus>);

impl FromIterator<PeerEntry> for ChildPeerStatuses {
    fn from_iter<T: IntoIterator<Item = PeerEntry>>(entries: T) -> Self {
        let mut peers = L1Map::new();
        for entry in entries {
            peers.insert(
                RootNodeIp::Ip(entry.ip),
                PeerConnectionStatus {
                    verified: entry.is_validator,
                    connection_count: entry.value,
                },
            );
        }
        Self(peers)
    }
}

impl ChildPeerStatuses {
    pub fn get(&self, ip: Ipv4Addr) -> Option<&PeerConnectionStatus> {
        self.0.get(&RootNodeIp::Ip(ip))
    }

    pub(super) fn wire(&self) -> Vec<PeerEntry> {
        self.0
            .iter()
            .map(|(&RootNodeIp::Ip(ip), status)| PeerEntry {
                ip,
                is_validator: status.verified,
                value: status.connection_count,
            })
            .collect()
    }
}

impl PartialEq for ChildPeerStatuses {
    /// 0x4e06b40 compares lengths before 0x4e56dc0 walks the two
    /// iterators. The storage tag and ring head are immaterial.
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && equal_rows(self.0.iter(), other.0.iter())
    }
}

impl Eq for ChildPeerStatuses {}

type Rows<'a> = node115_base::l1_map::Iter<'a, RootNodeIp, PeerConnectionStatus>;

// Preserve the iterator boundary at 0x4e06cc9.
#[inline(never)]
fn equal_rows(left: Rows<'_>, right: Rows<'_>) -> bool {
    left.eq(right)
}

impl Serialize for ChildPeerStatuses {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter())
    }
}

impl GossipRpc {
    /// Start with an empty report cache even when the peer store is populated.
    /// The task created at 0x5a625a2 shares the same store with the handler.
    pub fn child_peer_report(
        &self,
        home: &str,
        mut clock: impl FnMut() -> NaiveDateTime,
        draw: impl FnOnce() -> u32,
    ) -> ChildPeerReport {
        let log =
            DailyLiner::open(home, "node_logs/gossip_rpc", &mut clock, draw).into_hourly(&clock());
        ChildPeerReport {
            source: self.peers.clone(),
            output: Mutex::new(log),
            cached: None,
        }
    }
}

/// Periodic child-peer status task at 0x5a61e40.
pub struct ChildPeerReport {
    source: Arc<RwLock<ChildPeerStatuses>>,
    output: Mutex<DailyLiner>,
    cached: Option<ChildPeerStatuses>,
}

impl ChildPeerReport {
    pub fn last_report(&self) -> Option<&ChildPeerStatuses> {
        self.cached.as_ref()
    }

    /// Called after a completed wait. Release the peer guard before
    /// comparison and take the writer lock only on the changed path.
    pub fn record_if_changed(&mut self, now: impl FnOnce() -> NaiveDateTime) -> bool {
        let next = self.source.read().unwrap().clone();
        if self.cached.as_ref() == Some(&next) {
            return false;
        }
        {
            let mut log = self.output.lock().unwrap();
            let stamp = now();
            log.write_line(&stamp, |line| {
                serde_json::to_writer(line, &(stamp, ("child_peers status", &next)))
            });
        }
        // A normal return commits the cache even if the writer dropped a line.
        self.cached = Some(next);
        true
    }

    /// Supply the executor's relative sleep and UTC clock. The first wait
    /// precedes the initial report, including an empty snapshot.
    pub async fn run<F: Future<Output = ()>>(
        &mut self,
        mut sleep: impl FnMut(Duration) -> F,
        mut clock: impl FnMut() -> NaiveDateTime,
    ) -> ! {
        loop {
            sleep(Duration::from_secs(30)).await;
            self.record_if_changed(&mut clock);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn wrapped_rows_and_tree_compare_by_contents() {
        let mut rows = VecDeque::with_capacity(64);
        let status = PeerConnectionStatus {
            verified: false,
            connection_count: 17,
        };
        for i in 0..64 {
            rows.push_back((RootNodeIp::Ip([127, 0, 0, i].into()), status));
        }
        for i in 64..82 {
            rows.pop_front();
            rows.push_back((RootNodeIp::Ip([127, 0, 0, i].into()), status));
        }
        assert!(!rows.as_slices().1.is_empty());
        let mut tree = ChildPeerStatuses(L1Map::Large(rows.iter().copied().collect()));
        let ring = ChildPeerStatuses(L1Map::Small(rows));
        for mut rows in [ring.0.iter(), tree.0.iter()] {
            assert_eq!(rows.size_hint(), (64, Some(64)));
            rows.nth(45).unwrap();
            assert_eq!(rows.size_hint(), (18, Some(18)));
        }
        assert_eq!(ring, tree);
        assert_eq!(
            serde_json::to_vec(&ring).unwrap(),
            serde_json::to_vec(&tree).unwrap()
        );
        tree.0
            .get_mut(&RootNodeIp::Ip([127, 0, 0, 81].into()))
            .unwrap()
            .verified = true;
        assert_ne!(ring, tree);
    }
}
