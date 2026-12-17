use node_runtime::{
    ConnectionRegistry, ConnectionRejectReason,
    bincode_fork::{decode_from_slice, standard},
    gossip_rpc::{GossipRpc, PeerConnectionStatus},
    net_utils::{GossipRpcRequest, GossipRpcResponse, PeerEntry},
};
use node115_base::time::NaiveDateTime;
use std::{
    cell::Cell,
    fs,
    future::{poll_fn, ready},
    net::Ipv4Addr,
    path::PathBuf,
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 47);
fn stamp() -> NaiveDateTime {
    "2024-02-29T14:30:00".parse().unwrap()
}
fn home(suffix: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("verify-child-{suffix}-{}", std::process::id()));
    fs::create_dir(&p).unwrap();
    p
}
fn enter(r: &mut ConnectionRegistry, now: Instant) {
    r.admit_connection(IP, true, true, Duration::ZERO, now)
        .unwrap()
}
fn check(rpc: &GossipRpc, n: u64, verified: bool) {
    let actual = rpc.child_peers();
    assert_eq!(
        actual.get(IP).copied(),
        (n != 0).then_some(PeerConnectionStatus {
            verified,
            connection_count: n
        })
    );
    let bytes = rpc
        .respond(Ipv4Addr::LOCALHOST, &GossipRpcRequest::Peers)
        .unwrap();
    let (res, size) = decode_from_slice::<GossipRpcResponse>(&bytes, standard()).unwrap();
    assert_eq!(size, bytes.len());
    let rows = (n != 0)
        .then_some(PeerEntry {
            ip: IP,
            is_validator: verified,
            value: n,
        })
        .into_iter()
        .collect();
    assert_eq!(res, GossipRpcResponse::Peers(rows));
}
#[test]
fn two_streams_have_one_row_and_independent_checks() {
    let mut r = ConnectionRegistry::new(true, Duration::from_secs(60));
    let rpc = r.gossip_rpc();
    let root = home("claims");
    let path = root.to_str().unwrap();
    let log = r.gossip_connection_log(path, stamp, || 115);
    let mut reports = rpc.child_peer_report(path, stamp, || 115);
    let now = Instant::now();
    assert_eq!(
        r.admit_connection(IP, true, false, Duration::ZERO, now),
        Err(ConnectionRejectReason::FailedToVerifyPeer)
    );
    check(&rpc, 0, false);
    enter(&mut r, now);
    check(&rpc, 1, false);
    assert!(reports.record_if_changed(stamp));
    let mut a = log.checks(IP);
    a.record_success(|| {
        // Writer clock runs before the peer write lock.
        check(&rpc, 1, false);
        stamp()
    });
    check(&rpc, 1, true);
    assert!(reports.record_if_changed(stamp));
    enter(&mut r, now + Duration::from_secs(1));
    assert_eq!(
        r.admit_connection(IP, true, true, Duration::ZERO, now),
        Err(ConnectionRejectReason::PeerAlreadyConnected)
    );
    check(&rpc, 2, true);
    a.record_success(|| unreachable!());
    assert_eq!(a.successes(), 2);
    let mut b = log.checks(IP);
    b.record_success(stamp);
    assert_eq!(b.successes(), 1);
    assert_eq!(r.evict_expired(now + Duration::from_secs(60)), [IP]);
    check(&rpc, 1, true);
    assert!(!reports.record_if_changed(|| unreachable!()));
    let copy = r.clone();
    let other = copy.gossip_rpc();
    assert!(r.disconnect(IP));
    check(&rpc, 0, false);
    check(&other, 1, true);
    drop(copy);
    check(&other, 0, false);
    enter(&mut r, now);
    check(&rpc, 1, false);
    assert!(r.disconnect(IP));
    drop((log, a, b, reports));
    let log_dir = root.join("data/node_logs");
    let log_line =
        "[\"2024-02-29T14:30:00\",[\"marking node_ip as verified\",{\"Ip\":\"192.0.2.47\"}]]\n";
    assert_eq!(
        fs::read_to_string(log_dir.join("gossip_connections/hourly/20240229/14")).unwrap(),
        log_line.repeat(2)
    );
    let history = fs::read_to_string(log_dir.join("gossip_rpc/hourly/20240229/14")).unwrap();
    assert_eq!(history.lines().count(), 2);
    assert!(
        history
            .lines()
            .next()
            .unwrap()
            .contains("\"verified\":false")
    );
    assert!(
        history
            .lines()
            .last()
            .unwrap()
            .contains("\"verified\":true")
    );
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn disconnect_during_first_report_does_not_recreate_the_key() {
    let mut r = ConnectionRegistry::for_gossip(true);
    let rpc = r.gossip_rpc();
    let root = home("absent");
    let log = r.gossip_connection_log(root.to_str().unwrap(), stamp, || 115);
    enter(&mut r, Instant::now());
    let mut checks = log.checks(IP);
    checks.record_success(|| {
        assert!(r.disconnect(IP));
        stamp()
    });
    check(&rpc, 0, false);
    enter(&mut r, Instant::now());
    checks.record_success(|| unreachable!());
    check(&rpc, 1, false);
    drop((log, checks));
    let path = root.join("data/node_logs/gossip_connections/hourly/20240229/14");
    assert_eq!(fs::read_to_string(path).unwrap().lines().count(), 1);
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn ten_second_ticks_wait_for_the_verifier_and_stop_on_error() {
    let mut r = ConnectionRegistry::for_gossip(true);
    let rpc = r.gossip_rpc();
    let root = home("ticks");
    let log = r.gossip_connection_log(root.to_str().unwrap(), stamp, || 115);
    enter(&mut r, Instant::now());
    let mut checks = log.checks(IP);
    let ticks = Cell::new(0);
    let attempts = Cell::new(0);
    let times = Cell::new(0);
    {
        let mut task = pin!(checks.run(
            |delta| {
                assert_eq!(delta, Duration::from_secs(10));
                ticks.set(ticks.get() + 1);
                ready(())
            },
            |ip| {
                assert_eq!(ip, IP);
                attempts.set(attempts.get() + 1);
                let mut first = true;
                let fail = attempts.get() == 3;
                poll_fn(move |_| {
                    if std::mem::take(&mut first) {
                        return Poll::Pending;
                    }
                    Poll::Ready(if fail { Err("expired") } else { Ok(()) })
                })
            },
            || {
                times.set(times.get() + 1);
                stamp()
            }
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for n in 1..=3 {
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                (ticks.get(), attempts.get(), times.get()),
                (n, n, u32::from(n > 1))
            );
            check(&rpc, 1, n > 1);
        }
        assert_eq!(task.as_mut().poll(&mut cx), Poll::Ready("expired"));
    }
    assert_eq!(checks.successes(), 2);
    assert!(r.disconnect(IP));
    check(&rpc, 0, false);
    drop((log, checks));
    fs::remove_dir_all(root).unwrap();
}
