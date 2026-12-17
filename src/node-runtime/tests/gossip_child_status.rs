use node_runtime::{
    bincode_fork::{decode_from_slice, standard},
    gossip_rpc::{ChildPeerStatuses, GossipRpc},
    net_utils::{GossipRpcRequest, GossipRpcResponse, PeerEntry},
};
use node115_base::time::NaiveDateTime;
use std::{
    cell::Cell,
    fs,
    future::poll_fn,
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

fn peer(ip: [u8; 4], verified: bool, count: u64) -> PeerEntry {
    PeerEntry {
        ip: ip.into(),
        is_validator: verified,
        value: count,
    }
}

fn time(text: &str) -> NaiveDateTime {
    text.parse().unwrap()
}

#[test]
fn peers_reply_and_report_observe_the_same_values() {
    let rpc = GossipRpc::default();
    let a = peer([1, 2, 3, 255], false, u64::MAX);
    let b = peer([11, 0, 0, 0], true, 0);
    rpc.replace_peers([b, PeerEntry { value: 0, ..a }, a]);
    let old = rpc.child_peers();
    let body = rpc
        .respond(Ipv4Addr::LOCALHOST, &GossipRpcRequest::Peers)
        .unwrap();
    let (reply, n) = decode_from_slice::<GossipRpcResponse>(&body, standard()).unwrap();
    assert_eq!(n, body.len());
    assert_eq!(reply, GossipRpcResponse::Peers(vec![a, b]));
    assert!(!old.get(a.ip).unwrap().verified);
    assert_eq!(old.get(a.ip).unwrap().connection_count, u64::MAX);
    assert_eq!(
        serde_json::to_string(&old).unwrap(),
        r#"[[{"Ip":"1.2.3.255"},{"verified":false,"connection_count":18446744073709551615}],[{"Ip":"11.0.0.0"},{"verified":true,"connection_count":0}]]"#
    );
    rpc.replace_peers([a, b]);
    assert_eq!(old, rpc.child_peers());
    rpc.replace_peers([
        a,
        PeerEntry {
            is_validator: false,
            ..b
        },
    ]);
    assert_ne!(old, rpc.child_peers());
    rpc.replace_peers([
        PeerEntry {
            value: u64::MAX - 1,
            ..a
        },
        b,
    ]);
    assert_ne!(old, rpc.child_peers());
    rpc.replace_peers([a, peer([11, 0, 0, 1], true, 0)]);
    assert_ne!(old, rpc.child_peers());
    rpc.replace_peers([]);
    assert_eq!(rpc.child_peers(), ChildPeerStatuses::default());
    assert_ne!(old, rpc.child_peers());
}

#[test]
fn first_wait_changes_only_and_hourly_rollover() {
    let rpc = GossipRpc::default();
    let root = std::env::temp_dir().join(format!("child-report-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let early = time("2024-02-29T23:59:59");
    let late = time("2024-03-01T00:00:00");
    let mut report = rpc.child_peer_report(root.to_str().unwrap(), || early, || 115);
    assert!(report.last_report().is_none());
    let peer = peer([127, 0, 0, 1], true, 1);
    let waits = Cell::new(0);
    let stamps = Cell::new(0);
    let ready = Cell::new(false);
    {
        let sleeper = |delay| {
            assert_eq!(delay, Duration::from_secs(30));
            waits.set(waits.get() + 1);
            poll_fn(|_| {
                if ready.replace(false) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
        };
        let clock = || {
            let n = stamps.replace(stamps.get() + 1);
            if n == 0 {
                // The snapshot has already been released. This replacement
                // must first appear after the next completed interval.
                rpc.replace_peers([peer]);
                early
            } else {
                late
            }
        };
        let mut task = pin!(report.run(sleeper, clock));
        let mut cx = Context::from_waker(Waker::noop());
        for (wake, n, s) in [
            (false, 1, 0),
            (false, 1, 0),
            (true, 2, 1),
            (true, 3, 2),
            (true, 4, 2),
        ] {
            ready.set(wake);
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!((waits.get(), stamps.get()), (n, s));
        }
    }
    assert_eq!(report.last_report(), Some(&rpc.child_peers()));
    assert!(!report.record_if_changed(|| unreachable!()));
    rpc.replace_peers([]);
    assert!(report.record_if_changed(|| late));
    drop(report);
    let hourly = root.join("data/node_logs/gossip_rpc/hourly");
    assert_eq!(
        fs::read_to_string(hourly.join("20240229/23")).unwrap(),
        "[\"2024-02-29T23:59:59\",[\"child_peers status\",[]]]\n"
    );
    assert_eq!(
        fs::read_to_string(hourly.join("20240301/0")).unwrap(),
        concat!(
            "[\"2024-03-01T00:00:00\",[\"child_peers status\",[[{\"Ip\":\"127.0.0.1\"},{\"verified\":true,\"connection_count\":1}]]]]\n",
            "[\"2024-03-01T00:00:00\",[\"child_peers status\",[]]]\n"
        )
    );
    fs::remove_dir_all(root).unwrap();
}
