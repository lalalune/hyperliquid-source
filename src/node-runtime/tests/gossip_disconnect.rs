use node_runtime::{
    ConnectionRegistry,
    net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use std::{
    fs,
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

#[test]
fn disconnect_reports_the_original_start_and_only_releases_that_stream() {
    let ip = Ipv4Addr::new(203, 0, 113, 9);
    let first = Instant::now();
    let second = first + Duration::from_secs(9);
    let mut registry = ConnectionRegistry::new(true, Duration::from_secs(10));
    let rpc = registry.gossip_rpc();
    let dir = std::env::temp_dir().join(format!("disconnect-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let start = "2024-02-29T23:59:59.001".parse().unwrap();
    let stop = "2024-03-01T00:00:30".parse().unwrap();
    let log = registry.gossip_connection_log(dir.to_str().unwrap(), || start, || 115);
    let hello = TcpGreeting {
        send_abci: false,
        broadcast_group: BroadcastGroup::SplitClientBlocks,
        id: TcpId::Live,
    };
    log.record_greeting(ip, &hello, || start);
    for when in [first, second] {
        registry
            .admit_connection(ip, true, true, Duration::ZERO, when)
            .unwrap();
    }
    let mut times = [start, start, stop].into_iter();
    let reason = "peer verification failed: EOF\n\"closed\"";
    {
        let mut future = pin!(log.run_stream(
            ip,
            || times.next().unwrap(),
            async |mark| {
                mark();
                assert!(rpc.child_peers().get(ip).unwrap().verified);
                (u64::MAX, reason.to_string())
            }
        ));
        assert_eq!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready((u64::MAX, reason.into()))
        );
    }
    assert!(times.next().is_none());
    assert_eq!(rpc.child_peers().get(ip).unwrap().connection_count, 2);
    assert!(registry.disconnect_stream(ip, first));
    assert!(!registry.disconnect_stream(ip, first));
    assert!(
        registry
            .evict_expired(first + Duration::from_secs(10))
            .is_empty()
    );
    assert_eq!(rpc.child_peers().get(ip).unwrap().connection_count, 1);
    assert_eq!(
        registry.evict_expired(second + Duration::from_secs(10)),
        [ip]
    );
    drop(log);
    let path = dir.join("data/node_logs/gossip_connections/hourly");
    assert_eq!(
        fs::read_to_string(path.join("20240229/23")).unwrap(),
        concat!(
            "[\"2024-02-29T23:59:59.001\",[\"got tcp greeting\",{\"Ip\":\"203.0.113.9\"},false]]\n",
            "[\"2024-02-29T23:59:59.001\",[\"marking node_ip as verified\",{\"Ip\":\"203.0.113.9\"}]]\n"
        )
    );
    assert_eq!(
        fs::read_to_string(path.join("20240301/0")).unwrap(),
        concat!(
            "[\"2024-03-01T00:00:30\",[\"dropping connection\",{\"Ip\":\"203.0.113.9\"},",
            "\"peer verification failed: EOF\\n\\\"closed\\\"\",18446744073709551615,\"2024-02-29T23:59:59.001\"]]\n"
        )
    );
    fs::remove_dir_all(dir).unwrap();
}
