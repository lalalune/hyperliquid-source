#![forbid(unsafe_code)]

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod artifact;
mod lock;

fn main() {
    artifact::keep();
}

#[cfg(test)]
mod tests {
    use super::artifact::{ArtifactState, GossipPolicy, L1Map, snapshot_scope};
    use super::lock::{Lock, Site};
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn snapshot_small_l1map_preserves_fields() {
        let mut small = VecDeque::new();
        small.push_back(([1u8; 20], [2u8; 20]));
        let lock = Lock::new(ArtifactState {
            policy: GossipPolicy {
                oqf: Some(0.75),
                signers: L1Map::Small(small.clone()),
                fraction: 0.67,
            },
            index: 42,
        });
        let site = Site { fln: "node/src/gossip_config.rs", line: 387 };
        let got = snapshot_scope(&(0, false), &lock, &site);
        assert_eq!(got.oqf, Some(0.75));
        assert_eq!(got.fraction, 0.67);
        assert_eq!(got.signers, L1Map::Small(small));
    }

    #[test]
    fn snapshot_large_l1map_preserves_fields() {
        let mut large = BTreeMap::new();
        large.insert([3u8; 20], [4u8; 20]);
        large.insert([5u8; 20], [6u8; 20]);
        let lock = Lock::new(ArtifactState {
            policy: GossipPolicy {
                oqf: None,
                signers: L1Map::Large(large.clone()),
                fraction: 0.5,
            },
            index: 99,
        });
        let site = Site { fln: "node/src/gossip_config.rs", line: 387 };
        let got = snapshot_scope(&(1, true), &lock, &site);
        assert_eq!(got.oqf, None);
        assert_eq!(got.fraction, 0.5);
        assert_eq!(got.signers, L1Map::Large(large));
    }

    #[test]
    fn snapshot_empty_large_l1map() {
        let lock = Lock::new(ArtifactState {
            policy: GossipPolicy {
                oqf: None,
                signers: L1Map::Large(BTreeMap::new()),
                fraction: 0.0,
            },
            index: 0,
        });
        let site = Site { fln: "node/src/gossip_config.rs", line: 387 };
        let got = snapshot_scope(&(0, false), &lock, &site);
        assert_eq!(got.signers, L1Map::Large(BTreeMap::new()));
    }
}
