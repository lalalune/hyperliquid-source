use node_runtime::{
    Chain, ConnectionRegistry, ConnectionRejectReason, FirewallIps, GossipConfigInner,
    GossipPeerPolicy::{Any, Restricted},
    PeerRejectReason,
};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

fn ip(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, n)
}

fn registry() -> ConnectionRegistry {
    ConnectionRegistry::new(true, Duration::from_secs(60))
}

fn config() -> GossipConfigInner {
    GossipConfigInner::default_for_chain(Chain::Local, vec![ip(1)]).unwrap()
}

#[test]
fn admission_clips_but_preserves_the_file_value() {
    let mut cfg = config();
    assert_eq!(cfg.effective_peer_limit(), 8);
    for (raw, limit) in [
        (0, 8),
        (7, 8),
        (8, 8),
        (9, 9),
        (99, 99),
        (100, 100),
        (101, 100),
        (usize::MAX, 100),
    ] {
        cfg.n_gossip_peers = Some(raw);
        let mut reg = registry();
        reg.set_gossip_config(&cfg);
        assert_eq!(cfg.n_gossip_peers, Some(raw));
        assert_eq!(cfg.effective_peer_limit(), limit);
        let now = Instant::now();
        for n in 1..=limit {
            reg.admit_connection(ip(n as u8), true, true, Duration::ZERO, now)
                .unwrap();
        }
        assert_eq!(
            reg.admit_connection(ip(200), true, true, Duration::ZERO, now),
            Err(ConnectionRejectReason::PeerLimit(
                PeerRejectReason::MaxPeersReached
            ))
        );
        assert_eq!(reg.len(), limit);
        assert!(reg.disconnect(ip(1)));
        reg.admit_connection(ip(200), true, true, Duration::ZERO, now)
            .unwrap();
    }
}

#[test]
fn reserved_addresses_bypass_capacity_and_are_excluded_when_recounting() {
    let mut cfg = config();
    cfg.reserved_peer_ips = BTreeSet::from([ip(2), ip(2), ip(30)]);
    let mut reg = registry();
    reg.set_gossip_config(&cfg);
    let now = Instant::now();
    for n in 1..=9 {
        reg.admit_connection(ip(n), true, true, Duration::ZERO, now)
            .unwrap();
    }
    assert_eq!(
        reg.maybe_reject_peer_reason(ip(10), Any, None),
        Some(PeerRejectReason::MaxPeersReached)
    );
    reg.admit_connection(ip(30), true, true, Duration::ZERO, now)
        .unwrap();
    cfg.reserved_peer_ips.insert(ip(1));
    reg.set_gossip_config(&cfg);
    reg.admit_connection(ip(10), true, true, Duration::ZERO, now)
        .unwrap();
    cfg.reserved_peer_ips.clear();
    reg.set_gossip_config(&cfg);
    assert_eq!(reg.len(), 11);
    assert_eq!(
        reg.maybe_reject_peer_reason(ip(11), Any, None),
        Some(PeerRejectReason::MaxPeersReached)
    );
    assert_eq!(reg.evict_expired(now + Duration::from_secs(60)).len(), 11);
    assert_eq!(reg.maybe_reject_peer_reason(ip(11), Any, None), None);
}

#[test]
fn admission_order_prevents_charging_rejected_requests() {
    let now = Instant::now();
    let mut reg = registry();
    for n in 1..=8 {
        reg.admit_connection(ip(n), true, true, Duration::ZERO, now)
            .unwrap();
    }
    let ms = Some(1_800_000_000_000);
    let restricted = Restricted {
        chain: Chain::Mainnet,
        firewall_validators: &FirewallIps::default(),
        sentries: &Default::default(),
    };
    let peer = ip(9);
    assert_eq!(
        reg.maybe_reject_peer_reason(peer, restricted, ms),
        Some(PeerRejectReason::NotValidatorOrSentry)
    );
    assert_eq!(
        reg.maybe_reject_peer_reason(peer, Any, ms),
        Some(PeerRejectReason::MaxPeersReached)
    );
    let mut cfg = config();
    cfg.reserved_peer_ips.insert(peer);
    reg.set_gossip_config(&cfg);
    assert_eq!(
        reg.maybe_reject_peer_reason(peer, restricted, ms),
        Some(PeerRejectReason::NotValidatorOrSentry)
    );
    assert_eq!(reg.maybe_reject_peer_reason(peer, Any, ms), None);
    reg.set_gossip_config(&cfg);
    assert_eq!(
        reg.maybe_reject_peer_reason(peer, Any, ms),
        Some(PeerRejectReason::AbciStateRateLimited)
    );
    assert_eq!(reg.maybe_reject_peer_reason(peer, Any, None), None);
}

#[test]
fn abci_window_uses_utc_ten_minute_buckets_and_private_ipv4_exemption() {
    let mut reg = registry();
    let base = 1_800_000_000_000;
    let denied = Some(PeerRejectReason::AbciStateRateLimited);
    for peer in [
        ip(1),
        ip(2),
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(172, 32, 1, 1),
        Ipv4Addr::new(172, 15, 1, 1),
        Ipv4Addr::new(192, 169, 1, 1),
    ] {
        assert_eq!(reg.maybe_reject_peer_reason(peer, Any, Some(base)), None);
        assert_eq!(
            reg.maybe_reject_peer_reason(peer, Any, Some(base + 60_000)),
            denied
        );
        assert_eq!(
            reg.maybe_reject_peer_reason(peer, Any, Some(base + 599_999)),
            denied
        );
    }
    for peer in [
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(172, 16, 0, 0),
        Ipv4Addr::new(172, 31, 255, 255),
        Ipv4Addr::new(192, 168, 0, 1),
    ] {
        for _ in 0..3 {
            assert_eq!(reg.maybe_reject_peer_reason(peer, Any, Some(base)), None);
        }
    }
    assert_eq!(
        reg.maybe_reject_peer_reason(ip(1), Any, Some(base + 600_000)),
        None
    );
    assert_eq!(reg.maybe_reject_peer_reason(ip(1), Any, Some(base)), denied);
    assert_eq!(
        reg.maybe_reject_peer_reason(ip(2), Any, Some(base + 600_001)),
        None
    );
}

#[test]
fn rejection_tags_select_exact_diagnostics() {
    for (index, reason, text) in [
        (0, PeerRejectReason::MaxPeersReached, "max peers reached"),
        (
            1,
            PeerRejectReason::NotValidatorOrSentry,
            "not validator or sentry",
        ),
        (
            2,
            PeerRejectReason::AbciStateRateLimited,
            "abci state request rate limited",
        ),
    ] {
        assert_eq!(reason as u8, index);
        assert_eq!(reason.to_string(), text);
        assert_eq!(format!("{reason:>34}"), format!("{text:>34}"));
        assert_eq!(format!("{reason:.4}"), &text[..4]);
        assert_eq!(ConnectionRejectReason::PeerLimit(reason).to_string(), text);
    }
}

#[test]
fn second_stream_from_connected_peer_is_admitted_at_capacity() {
    let mut reg = registry();
    let now = Instant::now();
    for n in 1..=8 {
        reg.admit_connection(ip(n), true, true, Duration::ZERO, now)
            .unwrap();
    }
    // Capacity counts distinct IPs and each IP may hold two streams, so a
    // second stream from an already-connected peer changes no count.
    reg.admit_connection(ip(1), true, true, Duration::ZERO, now)
        .unwrap();
    assert_eq!(reg.len(), 8);
    assert_eq!(
        reg.admit_connection(ip(1), true, true, Duration::ZERO, now),
        Err(ConnectionRejectReason::PeerAlreadyConnected)
    );
    assert_eq!(
        reg.admit_connection(ip(9), true, true, Duration::ZERO, now),
        Err(ConnectionRejectReason::PeerLimit(
            PeerRejectReason::MaxPeersReached
        ))
    );
}
