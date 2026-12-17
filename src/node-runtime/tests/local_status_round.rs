//! RE-012 #115 status map, admission and remote round selection.
use net_utils::{GossipStatus, Hardfork, TcpListener};
use node_runtime::{
    LocalAbciCheckpoint, LocalAbciSnapshot, LocalStateDecision::*, LocalStatusPlan, NodeError,
    STATUS_RETRY_DELAY, evaluate_local_abci_state, query_gossip_status,
    query_local_abci_state_once,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const C: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const LOCAL: LocalAbciSnapshot = LocalAbciSnapshot {
    height: 100,
    hardfork: Hardfork {
        version: 4,
        round: 1000,
    },
    use_validator_ips: true,
};
const CURRENT: GossipStatus = GossipStatus {
    hardfork_height: 100,
    latest_height: 101,
    hardfork: Hardfork {
        version: 4,
        round: 10,
    },
    latest_consensus_round: None,
};

#[test]
fn one_ip_exception_uses_input_length_before_deduplication() {
    assert_eq!(
        query_local_abci_state_once(LOCAL, &[], |_, _| panic!()),
        InsufficientRpcStatuses
    );
    assert_eq!(
        query_local_abci_state_once(LOCAL, &[A], |_, _| Ok(None)),
        InsufficientRpcStatuses
    );
    assert_eq!(
        query_local_abci_state_once(LOCAL, &[A], |_, _| Ok(Some(CURRENT))),
        InitializeForUpgrade
    );
    for peers in [[A, A], [A, B]] {
        let mut seen = Vec::new();
        let result = query_local_abci_state_once(LOCAL, &peers, |ip, budget| {
            seen.push(ip);
            assert_eq!(budget, Duration::from_secs(10));
            Ok((ip == A).then_some(CURRENT))
        });
        assert_eq!(seen, peers);
        assert_eq!(result, InsufficientRpcStatuses);
    }
    assert_eq!(STATUS_RETRY_DELAY, Duration::from_secs(2));
}

#[test]
fn every_address_is_polled_and_only_successful_duplicates_replace() {
    let stale = GossipStatus {
        latest_height: 20100,
        ..CURRENT
    };
    let peers = [A, B, C, A, C, B];
    let mut replies = [
        Ok(Some(stale)),
        Ok(Some(CURRENT)),
        Ok(None),
        Ok(Some(CURRENT)),
        Err(NodeError::PeerTimeout),
        Ok(None),
    ]
    .into_iter();
    let mut seen = Vec::new();
    let result = query_local_abci_state_once(LOCAL, &peers, |ip, _| {
        seen.push(ip);
        replies.next().unwrap()
    });
    assert_eq!(seen, peers);
    assert_eq!(result, InitializeForUpgrade);
    // A later failed query leaves A's earlier observation in the map.
    let mut replies = [
        Ok(Some(stale)),
        Ok(Some(CURRENT)),
        Err(NodeError::PeerTimeout),
    ]
    .into_iter();
    assert_eq!(
        query_local_abci_state_once(LOCAL, &[A, B, A], |_, _| replies.next().unwrap()),
        StaleTooFarBehind
    );
    // No previous round can satisfy a subsequent poll.
    assert_eq!(
        query_local_abci_state_once(LOCAL, &[A, B], |ip, _| Ok((ip == B).then_some(CURRENT))),
        InsufficientRpcStatuses
    );
}

#[test]
fn replacing_a_peer_at_and_above_the_tree_threshold_preserves_other_statuses() {
    for count in [63, 64, 65, 97] {
        let mut peers: Vec<_> = (1..=count).map(|n| Ipv4Addr::new(192, 0, 2, n)).collect();
        peers.push(A);
        let mut first = true;
        let result = query_local_abci_state_once(LOCAL, &peers, |ip, _| {
            let mut status = CURRENT;
            if ip == A && first {
                first = false;
                status.latest_height = u64::MAX;
            }
            if ip.octets()[3] == count {
                status.hardfork_height = 101;
            }
            Ok(Some(status))
        });
        assert_eq!(result, StaleHardfork);
    }
}

#[test]
fn remote_hardfork_selects_window_lexicographically_and_consensus_max_is_independent() {
    let older = GossipStatus {
        hardfork: Hardfork {
            version: 3,
            round: u64::MAX,
        },
        latest_consensus_round: Some(410),
        ..CURRENT
    };
    // Winning version 4 contributes round 10. Local round 1000 is irrelevant.
    for pair in [[older, CURRENT], [CURRENT, older]] {
        assert_eq!(evaluate_local_abci_state(LOCAL, &pair), UseLocal);
    }
    let edge = GossipStatus {
        latest_consensus_round: Some(409),
        ..older
    };
    assert_eq!(
        evaluate_local_abci_state(LOCAL, &[edge, CURRENT]),
        InitializeForUpgrade
    );
    let newer = GossipStatus {
        hardfork: Hardfork {
            version: 4,
            round: 11,
        },
        ..CURRENT
    };
    assert_eq!(
        evaluate_local_abci_state(LOCAL, &[CURRENT, older, newer]),
        InitializeForUpgrade
    );
    let local = LocalAbciSnapshot {
        hardfork: Hardfork {
            version: 5,
            round: 0,
        },
        ..LOCAL
    };
    assert_eq!(
        evaluate_local_abci_state(local, &[edge, CURRENT]),
        InitializeForUpgrade
    );
}

#[test]
fn both_unsigned_saturation_edges_and_rejection_order() {
    let high = Hardfork {
        version: u64::MAX,
        round: u64::MAX - 1,
    };
    let local = LocalAbciSnapshot {
        height: u64::MAX - 1,
        hardfork: high,
        ..LOCAL
    };
    let mut remote = GossipStatus {
        hardfork: high,
        latest_height: u64::MAX,
        hardfork_height: u64::MAX,
        latest_consensus_round: Some(u64::MAX),
    };
    assert_eq!(
        evaluate_local_abci_state(local, &[CURRENT, remote]),
        StaleTooFarBehind
    );
    remote.latest_height -= 1;
    assert_eq!(
        evaluate_local_abci_state(local, &[CURRENT, remote]),
        StaleHardfork
    );
    remote.hardfork_height -= 1;
    assert_eq!(
        evaluate_local_abci_state(local, &[CURRENT, remote]),
        UseLocal
    );
    remote.latest_consensus_round = Some(u64::MAX - 1);
    assert_eq!(
        evaluate_local_abci_state(local, &[CURRENT, remote]),
        InitializeForUpgrade
    );
    let root_mode = LocalAbciSnapshot {
        use_validator_ips: false,
        ..local
    };
    assert_eq!(
        evaluate_local_abci_state(root_mode, &[CURRENT, remote]),
        UseLocal
    );
}

#[test]
fn raw_loopback_status_missing_wrong_variant_and_malformed_option() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let server = std::thread::spawn(move || {
        for body in [
            &[2, 0][..],
            &[1, 0],
            &[2, 2],
            &[2, 1, 100, 101, 4, 10, 1, 251, 154, 1],
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            assert_eq!(stream.recv_bytes(None, None).unwrap(), [2]);
            stream.send_bytes(body, None, None).unwrap();
        }
    });
    assert_eq!(query_gossip_status(addr), Ok(None));
    assert_eq!(
        query_gossip_status(addr),
        Err(NodeError::GossipRpc(
            "incorrect rpc response variant".into()
        ))
    );
    assert!(matches!(
        query_gossip_status(addr),
        Err(NodeError::GossipRpc(_))
    ));
    let result = query_local_abci_state_once(LOCAL, &[Ipv4Addr::LOCALHOST], |_, _| {
        query_gossip_status(addr)
    });
    assert_eq!(result, UseLocal);
    server.join().unwrap();
}

const CHECKPOINT: LocalAbciCheckpoint = LocalAbciCheckpoint {
    height: 100,
    round: 1000,
    hardfork_height: 14,
    hardfork: Hardfork {
        version: 3,
        round: 7,
    },
    scheduled_freeze_height: Some(100),
};

#[test]
fn root_deadline_uses_rewrite_result_and_accepts_exact_equality() {
    for (scheduled_freeze_height, seconds) in [(None, 540), (Some(101), 540), (Some(100), 840)] {
        for ns in [0, 1] {
            let before = LocalAbciCheckpoint {
                scheduled_freeze_height,
                ..CHECKPOINT
            };
            let mut checkpoint = before;
            let plan = checkpoint.prepare(Duration::new(seconds, ns), Some(&[A, B]), || panic!());
            if scheduled_freeze_height == Some(100) {
                assert_eq!(checkpoint.hardfork_height, 100);
                assert_eq!(checkpoint.hardfork, LOCAL.hardfork);
                assert_eq!(checkpoint.scheduled_freeze_height, None);
            } else {
                assert_eq!(checkpoint, before);
            }
            if ns == 0 {
                assert_eq!(plan, LocalStatusPlan::UseLocal);
                assert_eq!(plan.resolve(|_, _| panic!(), |_| panic!()), Ok(UseLocal));
            } else {
                let LocalStatusPlan::Query { local, peers } = &plan else {
                    panic!()
                };
                assert!(!local.use_validator_ips);
                assert_eq!(peers, &[A, B]);
                assert_eq!(local.hardfork, checkpoint.hardfork);
                assert_eq!(
                    plan.resolve(|_, _| Ok(Some(CURRENT)), |_| panic!()),
                    Ok(if seconds == 840 {
                        UseLocal
                    } else {
                        StaleHardfork
                    })
                );
            }
        }
    }
}

#[test]
fn validators_ignore_age_and_retry_with_the_same_peers_and_a_fresh_map() {
    let mut checkpoint = CHECKPOINT;
    let mut sources = 0;
    let plan = checkpoint.prepare(Duration::ZERO, None, || {
        sources += 1;
        vec![A, B]
    });
    assert_eq!(
        plan,
        LocalStatusPlan::Query {
            local: LOCAL,
            peers: vec![A, B]
        }
    );
    let mut waits = vec![];
    let mut ips = vec![];
    let result = plan.resolve(
        |ip, _| {
            ips.push(ip);
            Ok(matches!(ips.len(), 1 | 4 | 5 | 6).then_some(CURRENT))
        },
        |delay| {
            waits.push(delay);
            Ok(())
        },
    );
    assert_eq!(sources, 1);
    assert_eq!(waits, [Duration::from_secs(2); 2]);
    assert_eq!(ips, [A, B, A, B, A, B]);
    assert_eq!(result, Ok(InitializeForUpgrade));
    assert_eq!(
        result.unwrap().diagnostic_msg(),
        "initializing for network upgrade"
    );
}

#[test]
fn saturated_version_still_rewrites_round_and_empty_roots_do_not_select_validators() {
    let mut checkpoint = CHECKPOINT;
    checkpoint.hardfork.version = u64::MAX;
    let plan = checkpoint.prepare(Duration::from_secs(841), Some(&[]), || panic!());
    assert_eq!(
        checkpoint.hardfork,
        Hardfork {
            version: u64::MAX,
            round: 1000
        }
    );
    assert_eq!(checkpoint.scheduled_freeze_height, None);
    assert_eq!(
        plan.resolve(|_, _| panic!(), |_| Err(NodeError::PeerTimeout)),
        Err(NodeError::PeerTimeout)
    );
}

#[test]
#[should_panic(expected = "assertion failed: freeze_height >= self.locus.context.height()")]
fn past_freeze_is_rejected_before_the_age_check() {
    let mut checkpoint = LocalAbciCheckpoint {
        scheduled_freeze_height: Some(99),
        ..CHECKPOINT
    };
    checkpoint.prepare(Duration::ZERO, Some(&[A]), || panic!());
}
