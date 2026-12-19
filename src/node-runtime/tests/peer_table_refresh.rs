use std::net::Ipv4Addr;

use net_utils::PeerEntry;
use node_runtime::{Chain, GossipConfigInner, PeerTable};

fn entry(ip: Ipv4Addr, is_validator: bool, value: u64) -> PeerEntry {
    PeerEntry {
        ip,
        is_validator,
        value,
    }
}

#[test]
fn rediscovered_peer_row_is_refreshed_not_stale() {
    let local = Ipv4Addr::LOCALHOST;
    let remote = Ipv4Addr::new(192, 0, 2, 1);
    let mut cfg = GossipConfigInner::default_for_chain(Chain::Testnet, vec![local]).unwrap();
    cfg.try_new_peers = true;
    cfg.root_node_ips.clear();
    let mut table = PeerTable::from_config(&cfg);

    assert_eq!(table.merge_discovered(&[entry(remote, false, 1)]), 1);
    // Same peer in a later reply, now a validator with a new value: the
    // stored row must refresh, without counting as a newly added peer.
    assert_eq!(table.merge_discovered(&[entry(remote, true, 9)]), 0);
    assert_eq!(table.peers(), [entry(remote, true, 9)]);

    // A root peer keeps its configured validator row.
    let cfg = GossipConfigInner::default_for_chain(Chain::Testnet, vec![local]).unwrap();
    let mut table = PeerTable::from_config(&cfg);
    assert_eq!(table.merge_discovered(&[entry(local, false, 9)]), 0);
    assert_eq!(table.peers(), [entry(local, true, 0)]);
}
