use std::net::Ipv4Addr;

use node_runtime::net_utils::PeerEntry;
use node_runtime::{Chain, GossipConfigInner, PeerTable};

fn entry(n: u8) -> PeerEntry {
    PeerEntry {
        ip: Ipv4Addr::new(192, 0, 2, n),
        is_validator: false,
        value: 0,
    }
}

#[test]
fn peer_table_uses_the_clipped_effective_peer_limit() {
    // A config file may carry n_gossip_peers outside 8..=100; admission
    // clips it via effective_peer_limit (0 -> 8, 500 -> 100), and the
    // discovery table built from the same config must agree.
    for (raw, cap) in [(0usize, 8usize), (500, 100)] {
        let mut cfg =
            GossipConfigInner::default_for_chain(Chain::Testnet, vec![Ipv4Addr::new(192, 0, 2, 1)])
                .unwrap();
        cfg.n_gossip_peers = Some(raw);
        assert_eq!(cfg.effective_peer_limit(), cap);
        let mut table = PeerTable::from_config(&cfg);
        // Offer more distinct peers than the cap (root already occupies one slot).
        let offers: Vec<PeerEntry> = (2..=201u16).map(|n| entry(n as u8)).collect();
        let added = table.merge_discovered(&offers);
        assert_eq!(table.len(), cap, "raw={raw}");
        assert_eq!(added, cap - 1, "raw={raw}");
    }
}
