//! RE-012, node #115. Accept-side admission of the consensus network
//! listener: arm 1 of the server poll 0x2afa140 and the count wrapper
//! 0x29f7280. Ports are the requested ports from
//! research/work-items/RE-012-consensus-listener-port-115: 4003 for
//! `consensus network`, 3998 for `consensus external tx`. No sockets are
//! opened; connections run over in-process byte streams.
#![cfg(feature = "async-tcp")]

use net_utils::tcp::admission::{
    Admission, EXEMPT_PEER, MAX_CONNECTIONS_PER_PEER, PeerCounts, PeerKey, admit_network_peer,
};
use net_utils::tcp::asynchronous::Stream;
use net_utils::tcp::connection::{Next, serve};
use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::pin;
use std::task::{Context, Waker};

const NETWORK_PORT: u16 = 4003;
const EXTERNAL_TX_PORT: u16 = 3998;

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn key(ip: Ipv4Addr, listener_port: u16) -> PeerKey {
    PeerKey {
        ip: IpAddr::V4(ip),
        listener_port,
    }
}

fn never(ip: Ipv4Addr) -> bool {
    panic!("server_is_node_ip consulted for {ip}")
}

#[test]
fn constants_match_the_compared_immediates() {
    // cmp rcx, 2 at 0x29f7444; cmp r13d, 0x100007f at 0x29f7434 (little-endian 127.0.0.1).
    assert_eq!(MAX_CONNECTIONS_PER_PEER, 2);
    assert_eq!(u32::from_le_bytes(EXEMPT_PEER.octets()), 0x0100_007f);
}

#[test]
fn a_node_peer_gets_two_connections_per_listener_port() {
    let counts = PeerCounts::new();
    let ip = Ipv4Addr::new(192, 0, 2, 10);
    let asked = RefCell::new(Vec::new());
    let node = |peer: Ipv4Addr| {
        asked.borrow_mut().push(peer);
        true
    };
    for (peer_port, expected) in [
        (50001, Admission::Admitted),
        (50002, Admission::Admitted),
        (50003, Admission::ClosedOverLimit),
    ] {
        let peer = SocketAddr::from((ip, peer_port));
        assert_eq!(
            admit_network_peer(&counts, peer, NETWORK_PORT, node),
            expected
        );
    }
    // The peer's own port is not part of the key; the gate runs before the count.
    assert_eq!(*asked.borrow(), [ip, ip, ip]);
    assert_eq!(counts.count(key(ip, NETWORK_PORT)), Some(2));
    // The key holds the listener port, so an entry for the same address under
    // the external tx port is separate. This exercises the key only; the
    // external tx builder's own count step is not modeled.
    assert_eq!(counts.count(key(ip, EXTERNAL_TX_PORT)), None);
    assert!(counts.try_acquire(key(ip, EXTERNAL_TX_PORT)));
    assert_eq!(counts.count(key(ip, EXTERNAL_TX_PORT)), Some(1));
    assert_eq!(counts.count(key(ip, NETWORK_PORT)), Some(2));
}

#[test]
fn only_ipv4_127_0_0_1_skips_the_gate_and_the_cap_but_is_still_counted() {
    let counts = PeerCounts::new();
    let peer = SocketAddr::from((EXEMPT_PEER, 40000));
    for n in 1..=5u64 {
        assert_eq!(
            admit_network_peer(&counts, peer, NETWORK_PORT, never),
            Admission::Admitted
        );
        assert_eq!(counts.count(key(EXEMPT_PEER, NETWORK_PORT)), Some(n));
    }
    // Negative control: another loopback address is gated and capped.
    let other = Ipv4Addr::new(127, 0, 0, 2);
    let peer = SocketAddr::from((other, 40000));
    assert_eq!(
        admit_network_peer(&counts, peer, NETWORK_PORT, |_| false),
        Admission::ClosedNotNode
    );
    assert_eq!(
        admit_network_peer(&counts, peer, NETWORK_PORT, |_| true),
        Admission::Admitted
    );
    assert_eq!(
        admit_network_peer(&counts, peer, NETWORK_PORT, |_| true),
        Admission::Admitted
    );
    assert_eq!(
        admit_network_peer(&counts, peer, NETWORK_PORT, |_| true),
        Admission::ClosedOverLimit
    );
}

#[test]
fn ipv6_peers_close_before_any_lookup() {
    let counts = PeerCounts::new();
    for ip in [
        Ipv6Addr::LOCALHOST,
        EXEMPT_PEER.to_ipv6_mapped(),
        Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped(),
    ] {
        let peer = SocketAddr::V6(SocketAddrV6::new(ip, 40000, 0, 0));
        assert_eq!(
            admit_network_peer(&counts, peer, NETWORK_PORT, never),
            Admission::ClosedIpv6
        );
        assert_eq!(
            counts.count(PeerKey {
                ip: IpAddr::V6(ip),
                listener_port: NETWORK_PORT
            }),
            None
        );
    }
    assert_eq!(counts.count(key(EXEMPT_PEER, NETWORK_PORT)), None);
}

#[test]
fn a_rejected_gate_leaves_no_entry() {
    let counts = PeerCounts::new();
    let ip = Ipv4Addr::new(198, 51, 100, 7);
    let peer = SocketAddr::from((ip, 40000));
    assert_eq!(
        admit_network_peer(&counts, peer, NETWORK_PORT, |_| false),
        Admission::ClosedNotNode
    );
    assert_eq!(counts.count(key(ip, NETWORK_PORT)), None);
}

#[test]
fn release_decrements_existing_keys_only() {
    let counts = PeerCounts::new();
    let ip = Ipv4Addr::new(192, 0, 2, 11);
    counts.release(key(ip, NETWORK_PORT));
    assert_eq!(counts.count(key(ip, NETWORK_PORT)), None);
    assert!(counts.try_acquire(key(ip, NETWORK_PORT)));
    counts.release(key(ip, NETWORK_PORT));
    counts.release(key(ip, NETWORK_PORT));
    // Saturating decrement: the entry stays at zero.
    assert_eq!(counts.count(key(ip, NETWORK_PORT)), Some(0));
    assert!(counts.try_acquire(key(ip, NETWORK_PORT)));
    assert!(counts.try_acquire(key(ip, NETWORK_PORT)));
    assert!(!counts.try_acquire(key(ip, NETWORK_PORT)));
}

#[test]
fn a_served_connection_releases_its_slot_only_through_the_teardown() {
    let counts = PeerCounts::new();
    let v4 = Ipv4Addr::new(192, 0, 2, 40);
    let peer = SocketAddr::from((v4, 50000));
    let slot = key(v4, NETWORK_PORT);
    for expected in [
        Admission::Admitted,
        Admission::Admitted,
        Admission::ClosedOverLimit,
    ] {
        assert_eq!(
            admit_network_peer(&counts, peer, NETWORK_PORT, |_| true),
            expected
        );
    }
    // The peer closes at once: the first frame read fails, the loop ends and
    // the teardown decrements the shared count.
    run(async {
        let (peer_end, server) = tokio::io::duplex(64);
        drop(peer_end);
        let shared = counts.clone();
        serve(
            Stream::new(server, v4, NETWORK_PORT),
            IpAddr::V4(v4),
            NETWORK_PORT,
            false,
            |_| panic!("unexpected alert"),
            |_| panic!("unexpected frame"),
            move |ip, listener_port| shared.release(PeerKey { ip, listener_port }),
        )
        .await;
    });
    assert_eq!(counts.count(slot), Some(1));
    assert_eq!(
        admit_network_peer(&counts, peer, NETWORK_PORT, |_| true),
        Admission::Admitted
    );
    // A connection future dropped while its read is pending keeps its count.
    run(async {
        let (_peer_end, server) = tokio::io::duplex(64);
        let shared = counts.clone();
        let mut task = pin!(serve(
            Stream::new(server, v4, NETWORK_PORT),
            IpAddr::V4(v4),
            NETWORK_PORT,
            false,
            |_| panic!("unexpected alert"),
            |_| Next::Continue,
            move |ip, listener_port| shared.release(PeerKey { ip, listener_port }),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(task.as_mut().poll(&mut cx).is_pending());
    });
    assert_eq!(counts.count(slot), Some(2));
    assert_eq!(
        admit_network_peer(&counts, peer, NETWORK_PORT, |_| true),
        Admission::ClosedOverLimit
    );
}
