//! #115 keys the per-IP permit registry on the socket IP as received.
//! 0x2afa5ff..0x2afa691 copies the V4 or V6 bytes and their tag into the
//! 17-byte key; 0x4770f40, 0x4774c50 and 0x47849c0 pass that key on
//! unchanged to the lookup at 0x476bf70. No IPv4-mapped folding occurs.
#![cfg(all(feature = "tokio-permits", feature = "async-tcp"))]

use net_utils::IpSemaphore;
use net_utils::tcp::admission::ConsensusRpcAdmission;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn mapped_and_plain_ipv4_hold_separate_consensus_rpc_limits() {
    let pool = ConsensusRpcAdmission::default();
    let v4 = Ipv4Addr::new(192, 0, 2, 7);
    let plain = |port| SocketAddr::new(IpAddr::V4(v4), port);
    let mapped = |port| SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), port);
    let mut held = Vec::new();
    for port in 9001..=9004 {
        held.push(pool.admit(plain(port), (), |_, _| unreachable!()).unwrap());
    }
    assert!(pool.admit(plain(9005), (), |_, _| {}).is_none());
    // The mapped spelling is a different 17-byte key with its own 4 permits.
    for port in 9005..=9008 {
        held.push(pool.admit(mapped(port), (), |_, _| unreachable!()).unwrap());
    }
    let mut reported = None;
    assert!(pool.admit(mapped(9009), (), |m, a| reported = Some((m, a))).is_none());
    assert_eq!(reported, Some(("Dropping tcp stream over concurrency limit", mapped(9009))));
}

#[test]
fn semaphore_counts_each_spelling_separately() {
    let sem = IpSemaphore::new("key", 10, 1);
    let v4: IpAddr = "203.0.113.7".parse().unwrap();
    let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
    let _a = sem.try_acquire(v4).unwrap();
    let _b = sem.try_acquire(mapped).unwrap();
    assert_eq!(sem.ip_in_use(v4), 1);
    assert_eq!(sem.ip_in_use(mapped), 1);
    assert_eq!(sem.global_available(), 8);
}
