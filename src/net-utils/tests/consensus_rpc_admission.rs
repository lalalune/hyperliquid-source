#![cfg(all(feature = "tokio-permits", feature = "async-tcp"))]

use net_utils::tcp::admission::ConsensusRpcAdmission;
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr};

#[test]
fn same_ip_across_ports_rejects_before_stream_release_and_refunds_global() {
    struct Stream<'a>(&'a Cell<bool>);
    impl Drop for Stream<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    let pool = ConsensusRpcAdmission::default();
    let peer = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut held = Vec::new();
    for port in 1000..1004 {
        held.push(pool.admit(peer(port), (), |_, _| unreachable!()).unwrap());
    }
    let dropped = Cell::new(false);
    let mut reported = false;
    let rejected = pool.admit(peer(1004), Stream(&dropped), |message, addr| {
        assert!(!dropped.get());
        assert_eq!(addr, peer(1004));
        assert_eq!(message, "Dropping tcp stream over concurrency limit");
        reported = true;
    });
    assert!(rejected.is_none() && reported && dropped.get());

    for host in 1..=28 {
        let addr = SocketAddr::from(([192, 0, 2, host], 1000));
        held.push(pool.admit(addr, (), |_, _| unreachable!()).unwrap());
    }
    let other = SocketAddr::from(([192, 0, 2, 29], 1000));
    assert!(pool.admit(other, (), |_, _| {}).is_none());
    drop(held.remove(0));
    assert!(pool.admit(peer(1004), (), |_, _| unreachable!()).is_some());
}

#[test]
fn ipv6_scope_and_flow_do_not_partition_the_address() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let pool = ConsensusRpcAdmission::default();
    let addr = |n| SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 80, n, n));
    let held: Vec<_> = (0..4)
        .map(|n| pool.admit(addr(n), (), |_, _| unreachable!()).unwrap())
        .collect();
    assert!(
        pool.admit(addr(4), (), |_, a| assert_eq!(a, addr(4)))
            .is_none()
    );
    drop(held);
    assert!(pool.admit(addr(4), (), |_, _| unreachable!()).is_some());
}
