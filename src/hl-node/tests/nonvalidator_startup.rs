use hl_node::cli::{CliAction, ParsedCommand, parse_args};
use node_runtime::{Chain, GossipArtifact, NodeError};

fn command(chain: &str, name: &str) -> ParsedCommand {
    let CliAction::Command(cmd) = parse_args(["--chain", chain, name]).unwrap() else {
        panic!("expected parsed command")
    };
    cmd
}

#[test]
fn chain_gate_precedes_loading_and_listener() {
    let no_read = |_| panic!("unexpected artifact read");
    assert_eq!(
        command("Local", "run-non-validator")
            .prepare_non_validator(no_read)
            .unwrap_err(),
        NodeError::Config("unsupported chain".into())
    );
    assert!(
        command("Local", "run-validator")
            .prepare_non_validator(no_read)
            .unwrap()
            .is_none()
    );
    let startup = command("Sandbox", "run-non-validator")
        .prepare_non_validator(no_read)
        .unwrap()
        .unwrap();
    let policy = startup.artifacts().snapshot();
    assert!(policy.signers.is_empty());
    assert_eq!((policy.index, policy.fraction), (0, 0.0));
    assert_eq!(startup.listen_address().to_string(), "0.0.0.0:4001");
}

#[test]
fn required_policy_crosses_first_poll_or_stops_startup() {
    for chain in [Chain::Testnet, Chain::Mainnet] {
        let cmd = command(chain.as_str(), "run-non-validator");
        let err = NodeError::Config("unavailable".into());
        assert_eq!(
            cmd.prepare_non_validator(|_| Err(err.clone())).unwrap_err(),
            err
        );
        let startup = cmd
            .prepare_non_validator(|actual| {
                assert_eq!(actual, chain);
                Ok(GossipArtifact {
                    index: u64::MAX,
                    fraction: 0.75,
                    ..Default::default()
                })
            })
            .unwrap()
            .unwrap();
        assert_eq!(startup.chain(), chain);
        let policy = startup.artifacts().snapshot();
        assert_eq!((policy.index, policy.fraction), (u64::MAX, 0.75));
        assert_eq!(startup.listen_address().to_string(), "0.0.0.0:4001");
    }
}

#[cfg(unix)]
mod ready {
    use super::*;
    use node_runtime::gossip_config::{GossipStartup, OVERRIDE_GOSSIP_CONFIG_FILENAME};
    use std::{
        cell::Cell,
        fs,
        future::poll_fn,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    fn prepare(chain: Chain) -> hl_node::cli::NonValidatorStartup {
        command(chain.as_str(), "run-non-validator")
            .prepare_non_validator(|_| {
                Ok(GossipArtifact {
                    index: 73,
                    ..Default::default()
                })
            })
            .unwrap()
            .unwrap()
    }

    fn context() -> Context<'static> {
        Context::from_waker(Waker::noop())
    }

    #[test]
    fn absent_vector_selects_chain_table_after_bind() {
        let dir = std::env::temp_dir().join(format!("absent-override-{}", std::process::id()));
        assert!(!dir.exists());
        for (chain, octets) in [
            (Chain::Sandbox, vec![[54, 95, 235, 126]]),
            (
                Chain::Testnet,
                vec![[13, 231, 133, 202], [54, 249, 160, 165]],
            ),
            (Chain::Mainnet, vec![]),
        ] {
            let future = prepare(chain).bind_and_resolve(&dir, |addr| {
                assert_eq!(addr.to_string(), "0.0.0.0:4001");
                std::future::ready(41u32)
            });
            let Poll::Ready(result) = pin!(future).poll(&mut context()) else {
                panic!("unexpected suspension")
            };
            if chain == Chain::Mainnet {
                assert!(matches!(result, Err(NodeError::MissingConfigFln(_))));
            } else {
                let ready = result.unwrap();
                assert_eq!(ready.listener, 41);
                let GossipStartup::Fixed(cfg) = ready.gossip else {
                    panic!("expected fallback")
                };
                assert_eq!(cfg.chain, chain);
                assert_eq!(
                    cfg.root_node_ips
                        .iter()
                        .map(|ip| ip.octets())
                        .collect::<Vec<_>>(),
                    octets
                );
            }
        }
    }

    #[test]
    fn pending_listener_defers_override_and_retains_policy() {
        let dir = std::env::temp_dir().join(format!("mode2-override-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
        fs::write(&path, b"{").unwrap();
        let count = Cell::new(0);
        let future = prepare(Chain::Mainnet).bind_and_resolve(&dir, |_| {
            poll_fn(|_| {
                count.set(count.get() + 1);
                if count.get() == 1 {
                    Poll::Pending
                } else {
                    Poll::Ready(17)
                }
            })
        });
        let mut future = pin!(future);
        assert!(future.as_mut().poll(&mut context()).is_pending());
        fs::write(
            &path,
            br#"{"root_node_ips":[{"Ip":"192.0.2.3"}],"try_new_peers":false,"chain":"Mainnet"}"#,
        )
        .unwrap();
        let Poll::Ready(Ok(ready)) = future.poll(&mut context()) else {
            panic!("did not resolve override")
        };
        assert_eq!(count.get(), 2);
        assert_eq!(ready.listener, 17);
        assert_eq!(ready.artifacts.snapshot().index, 73);
        let GossipStartup::Override(file) = ready.gossip else {
            panic!("expected override")
        };
        assert_eq!(file.current().root_node_ips[0].octets(), [192, 0, 2, 3]);
        let mismatch =
            br#"{"root_node_ips":[{"Ip":"192.0.2.3"}],"try_new_peers":false,"chain":"Sandbox"}"#;
        for (text, wrong_chain) in [(b"{".as_slice(), false), (mismatch.as_slice(), true)] {
            fs::write(&path, text).unwrap();
            let future = prepare(Chain::Testnet).bind_and_resolve(&dir, |_| std::future::ready(()));
            let Poll::Ready(Err(err)) = pin!(future).poll(&mut context()) else {
                panic!("accepted invalid override")
            };
            if wrong_chain {
                assert!(matches!(err, NodeError::Config(_)))
            } else {
                assert!(matches!(err, NodeError::InvalidConfigFln { .. }))
            }
        }
        fs::remove_file(path).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn mode_two_checks_both_directories_only_after_explicit_enable() {
    use std::task::{Context, Poll, Waker};
    let dir = std::env::temp_dir().join(format!("mode2-no-roots-{}", std::process::id()));
    assert!(!dir.exists());
    for chain in [Chain::Sandbox, Chain::Testnet, Chain::Mainnet] {
        for (flag, expected) in [
            (Err(()), &[][..]),
            (Ok(None), &[][..]),
            (Ok(Some(false)), &[][..]),
            (
                Ok(Some(true)),
                &["visor_time_lock", "publisher_visor_time_lock"][..],
            ),
        ] {
            let startup = command(chain.as_str(), "run-non-validator")
                .prepare_non_validator(|_| Ok(GossipArtifact::default()))
                .unwrap()
                .unwrap();
            let reads = std::cell::Cell::new(0);
            let mut seen = Vec::new();
            {
                let mut pending = true;
                let f = startup.bind_with_time_locks(
                    &dir,
                    |_| {
                        std::future::poll_fn(move |_| {
                            if std::mem::take(&mut pending) {
                                Poll::Pending
                            } else {
                                Poll::Ready(())
                            }
                        })
                    },
                    |path| {
                        assert_eq!(path, dir.join("spawn_visor_time_lock_alerter"));
                        reads.set(reads.get() + 1);
                        flag
                    },
                    |name| seen.push(name),
                );
                let mut f = std::pin::pin!(f);
                let mut cx = Context::from_waker(Waker::noop());
                assert!(f.as_mut().poll(&mut cx).is_pending());
                assert_eq!(reads.get(), 0);
                let Poll::Ready(result) = f.poll(&mut cx) else {
                    panic!("still pending")
                };
                if chain == Chain::Mainnet {
                    assert!(matches!(result, Err(NodeError::MissingConfigFln(_))));
                } else {
                    result.unwrap();
                }
            }
            assert_eq!(reads.get(), 1);
            assert_eq!(seen, expected);
        }
    }
}

#[cfg(unix)]
#[test]
fn alerter_records_use_provider_order_and_independent_fallbacks() {
    use node_runtime::firewall::TimeLockInput;
    use std::task::{Context, Poll, Waker};
    let dir = std::env::temp_dir().join(format!("mode2-records-{}", std::process::id()));
    assert!(!dir.exists());
    let mut records = Vec::new();
    let startup = command("Testnet", "run-non-validator")
        .prepare_non_validator(|_| Ok(GossipArtifact::default()))
        .unwrap()
        .unwrap();
    let f = startup.bind_with_alerter_inputs(
        &dir,
        |_| std::future::ready(()),
        |_| Ok::<_, ()>(Some(true)),
        |path| {
            if path == dir.join("visor_time_lock") {
                Some(vec![
                    b"9.json".as_slice(),
                    b"2.json",
                    b"9.json",
                    b"+0001.json",
                    b"18446744073709551616.json",
                    b"3.JSON",
                    b"7.json.json",
                    b"-2.json",
                ])
            } else {
                assert_eq!(path, dir.join("publisher_visor_time_lock"));
                None
            }
        },
        |path| {
            if path == dir.join("visor_time_lock/active") {
                Some(b"17\n".as_slice())
            } else {
                assert_eq!(path, dir.join("publisher_visor_time_lock/active"));
                Some(b"+18446744073709551615".as_slice())
            }
        },
        |input| records.push(input),
    );
    assert!(matches!(
        std::pin::pin!(f).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(
        records,
        [
            TimeLockInput {
                last: 1,
                active: 0,
                chain: Chain::Testnet,
                publisher: false
            },
            TimeLockInput {
                last: 0,
                active: u64::MAX,
                chain: Chain::Testnet,
                publisher: true
            },
        ]
    );
}

#[test]
fn decimal_rejections_do_not_replace_an_earlier_index() {
    use node_runtime::firewall::TimeLockInput;
    for (raw, expected) in [
        ("", 0),
        ("+", 0),
        ("-1", 0),
        (" 3", 0),
        ("0000000000000000000017", 17),
        ("18446744073709551615", u64::MAX),
        ("18446744073709551616", 0),
        ("184467440737095516150", 0),
        ("3\n", 0),
        ("++4", 0),
    ] {
        let file = format!("{raw}.json");
        let row = TimeLockInput::from_candidates(
            Chain::Sandbox,
            false,
            [b"7.json".as_slice(), file.as_bytes()],
            || Some(raw.as_bytes()),
        );
        assert_eq!(
            (row.last, row.active),
            (if expected == 0 { 7 } else { expected }, expected),
            "{raw:?}"
        );
    }
    let row = TimeLockInput::from_candidates(
        Chain::Sandbox,
        false,
        [b"7.json".as_slice(), b"0.json"],
        || None::<&[u8]>,
    );
    assert_eq!((row.last, row.active), (0, 0));
    let row = TimeLockInput::from_candidates(
        Chain::Sandbox,
        false,
        [b"\xff.json".as_slice(), b".json"],
        || Some(b"4"),
    );
    assert_eq!((row.last, row.active), (0, 4));
}

#[cfg(unix)]
mod checkpoint {
    use super::*;
    use net_utils::{GossipStatus, Hardfork};
    use node_runtime::{LocalAbciCheckpoint, LocalStateDecision};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    fn restored() -> LocalAbciCheckpoint {
        LocalAbciCheckpoint {
            height: 91,
            round: 23,
            hardfork_height: 11,
            hardfork: Hardfork {
                version: 7,
                round: 5,
            },
            scheduled_freeze_height: None,
        }
    }

    fn startup(chain: &str, directory: &std::path::Path) -> hl_node::cli::NonValidatorGossip<u8> {
        let future = command(chain, "run-non-validator")
            .prepare_non_validator(|_| Ok(GossipArtifact::default()))
            .unwrap()
            .unwrap()
            .bind_and_resolve(directory, |_| std::future::ready(29));
        let Poll::Ready(Ok(ready)) =
            std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("expected selected roots");
        };
        ready
    }

    #[test]
    fn root_deadline_and_freeze_are_applied_once_before_retries() {
        let dir = std::env::temp_dir().join(format!("mode2-fixed-{}", std::process::id()));
        assert!(!dir.exists());
        let ready = startup("Testnet", &dir);
        for (freeze, seconds) in [(None, 540), (Some(92), 540), (Some(91), 840)] {
            for nanos in [0, 1] {
                let mut state = restored();
                state.scheduled_freeze_height = freeze;
                let mut calls = Vec::new();
                let mut waits = Vec::new();
                let decision = ready
                    .check_checkpoint(
                        &mut state,
                        Duration::new(seconds, nanos),
                        |ip, timeout| {
                            assert_eq!(timeout, Duration::from_secs(10));
                            calls.push(ip.octets());
                            match calls.len() {
                                1 => Err(NodeError::Config("timeout".into())),
                                2..=4 => Ok(Some(GossipStatus {
                                    latest_height: if calls.len() == 2 { 20091 } else { 20090 },
                                    hardfork_height: 91,
                                    hardfork: Hardfork {
                                        version: 8,
                                        round: 23,
                                    },
                                    latest_consensus_round: None,
                                })),
                                _ => panic!("unexpected extra retry"),
                            }
                        },
                        |delay| {
                            waits.push(delay);
                            Ok(())
                        },
                    )
                    .unwrap();
                if nanos == 0 {
                    assert!(calls.is_empty() && waits.is_empty());
                } else {
                    assert_eq!(calls, [[13, 231, 133, 202], [54, 249, 160, 165]].repeat(2));
                    assert_eq!(waits, [Duration::from_secs(2)]);
                }
                assert_eq!(
                    decision,
                    if nanos == 0 || freeze == Some(91) {
                        LocalStateDecision::UseLocal
                    } else {
                        LocalStateDecision::StaleHardfork
                    }
                );
                if freeze == Some(91) {
                    assert_eq!(
                        (
                            state.hardfork.version,
                            state.hardfork.round,
                            state.hardfork_height,
                            state.scheduled_freeze_height
                        ),
                        (8, 23, 91, None)
                    );
                }
            }
        }
        assert_eq!(ready.listener, 29);
    }

    #[test]
    fn selected_override_survives_file_removal_and_wait_interruption() {
        let dir = std::env::temp_dir().join(format!("mode2-status-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("override_gossip_config.json");
        std::fs::write(
            &path,
            br#"{"root_node_ips":[{"Ip":"192.0.2.41"}],"try_new_peers":false,"chain":"Mainnet"}"#,
        )
        .unwrap();
        let ready = startup("Mainnet", &dir);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
        for available in [false, true] {
            let result = ready.check_checkpoint(
                &mut restored(),
                Duration::from_secs(541),
                |ip, _| {
                    assert_eq!(ip.octets(), [192, 0, 2, 41]);
                    Ok(available.then_some(GossipStatus {
                        latest_height: 20091,
                        hardfork_height: 92,
                        hardfork: restored().hardfork,
                        latest_consensus_round: None,
                    }))
                },
                |_| Err(NodeError::Config("interrupted".into())),
            );
            assert_eq!(
                result,
                if available {
                    Ok(LocalStateDecision::StaleTooFarBehind)
                } else {
                    Err(NodeError::Config("interrupted".into()))
                }
            );
        }
    }
    #[test]
    fn fresh_checks_chain_but_stale_and_missing_seed_the_child() {
        use hl_node::cli::CheckpointHandoff;
        let dir = std::env::temp_dir().join(format!("mode2-handoff-{}", std::process::id()));
        assert!(!dir.exists());
        let ready = startup("Testnet", &dir);
        let no_query = |_, _| panic!("immediate arm queried");
        let no_wait = |_| panic!("unexpected retry");
        let select = |chain| {
            ready.select_checkpoint(
                Some((chain, restored())),
                Duration::from_secs(540),
                no_query,
                no_wait,
            )
        };
        assert_eq!(
            select(Chain::Testnet),
            Ok(CheckpointHandoff::Fresh(restored()))
        );
        assert_eq!(select(Chain::Sandbox), Err(NodeError::Chain));
        assert!(select(Chain::Testnet).unwrap().catch_up_peers().is_none());

        let CheckpointHandoff::Missing(config) = ready
            .select_checkpoint(None, Duration::MAX, no_query, no_wait)
            .unwrap()
        else {
            panic!("missing state did not enter catch-up");
        };
        assert_eq!(
            config
                .root_node_ips
                .iter()
                .map(|ip| ip.octets())
                .collect::<Vec<_>>(),
            [[13, 231, 133, 202], [54, 249, 160, 165]]
        );
        for (height, fork) in [(20091, 91), (20090, 92), (20090, 91)] {
            let handoff = ready.select_checkpoint(
                Some((Chain::Sandbox, restored())),
                Duration::from_secs(541),
                |_, _| {
                    Ok(Some(GossipStatus {
                        latest_height: height,
                        hardfork_height: fork,
                        hardfork: restored().hardfork,
                        latest_consensus_round: None,
                    }))
                },
                no_wait,
            );
            if height == 20090 && fork == 91 {
                assert_eq!(handoff, Err(NodeError::Chain));
            } else {
                assert_eq!(handoff, Ok(CheckpointHandoff::Stale(config.clone())));
            }
        }
    }

    #[test]
    fn override_snapshot_is_owned_and_preserves_failed_and_repeated_roots() {
        use hl_node::cli::CheckpointHandoff;
        let dir = std::env::temp_dir().join(format!("mode2-snapshot-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("override_gossip_config.json");
        std::fs::write(&path, br#"{"root_node_ips":[{"Ip":"192.0.2.4"},{"Ip":"192.0.2.9"},{"Ip":"192.0.2.7"},{"Ip":"192.0.2.4"}],"try_new_peers":false,"chain":"Mainnet","split_client_blocks":true}"#).unwrap();
        let ready = startup("Mainnet", &dir);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
        let result = ready.select_checkpoint(
            Some((Chain::Mainnet, restored())),
            Duration::from_secs(541),
            |ip, _| {
                Ok((ip.octets()[3] != 9).then_some(GossipStatus {
                    latest_height: 20091,
                    hardfork_height: 91,
                    hardfork: restored().hardfork,
                    latest_consensus_round: None,
                }))
            },
            |_| panic!("two valid distinct replies"),
        );
        drop(ready);
        let handoff = result.unwrap();
        check_request(&handoff);
        let mut peers = handoff.catch_up_peers().unwrap();
        let mut draws = 0;
        for (last, count) in [(9, 3), (4, 5), (7, 6), (4, 6), (9, 9)] {
            let (ip, chain) = peers
                .select_peer(|| {
                    draws += 1;
                    0
                })
                .unwrap();
            assert_eq!((ip.octets(), chain, draws), ([192, 0, 2, last], Chain::Mainnet, count));
        }
        let CheckpointHandoff::Stale(config) = handoff else {
            panic!("expected stale");
        };
        assert_eq!(
            config
                .root_node_ips
                .iter()
                .map(|ip| ip.octets()[3])
                .collect::<Vec<_>>(),
            [4, 9, 7, 4]
        );
        assert_eq!(config.chain, Chain::Mainnet);
        assert!(!config.try_new_peers);
        assert!(config.split_client_blocks);
    }

    fn check_request(handoff: &hl_node::cli::CheckpointHandoff) {
        use net_utils::{AbciStreamGreeting, GreetingHash};
        use node_runtime::StateQuorum;
        let mut attempts = handoff.catch_up_peers().unwrap();
        let check = |req: hl_node::cli::CatchUpRequest, last| {
            assert_eq!(req.peer.ip().octets(), [192, 0, 2, last]);
            assert_eq!(req.peer.port(), 4001);
            assert_eq!(req.timeout, Duration::from_secs(60));
            assert_eq!(req.reply_limit, 4_000_000_000);
            assert_eq!(
                bincode_fork::encode_to_vec(req.greeting, bincode_fork::standard()).unwrap(),
                [1, 0, 0]
            );
        };
        let skip = |_: &node_runtime::StateVote, _: StateQuorum<'_>| panic!("unexpected quorum");
        assert!(matches!(
            attempts.request_state(
                || 0,
                |req| {
                    check(req, 9);
                    Ok(AbciStreamGreeting::Kind3)
                },
                skip
            ),
            Some(Err(NodeError::PeerInconsistentGreeting))
        ));
        let blob = vec![0x91, 0x01];
        let last = [7; 32];
        let first = node115_abci::abci_hash::compute_linked_l1_digest(&blob, &last);
        let reply = || AbciStreamGreeting::Kind0 {
            height: 37,
            blob: bincode_fork::ByteVec(blob.clone()),
            hash: Box::new(GreetingHash::Signatures {
                first,
                left: vec![],
                right: vec![],
                last,
            }),
        };
        let mut gates = vec![];
        let admitted = attempts
            .request_state(
                || 0,
                |req| {
                    check(req, 4);
                    Ok(reply())
                },
                |vote, gate| {
                    assert_eq!((vote.height, vote.l1_hash), (37, first));
                    gates.push(match gate {
                        StateQuorum::Left(_) => 0,
                        StateQuorum::Right(_) => 1,
                        _ => panic!(),
                    });
                    true
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(gates, [0, 1]);
        assert_eq!(admitted.serialized_state.0, blob);
        assert!(matches!(
            attempts.request_state(
                || 0,
                |_| Ok(reply()),
                |_, gate| {
                    assert!(matches!(gate, StateQuorum::Left(_)));
                    false
                }
            ),
            Some(Err(NodeError::L1HashNoQuorum))
        ));
        let mut corrupt = reply();
        if let AbciStreamGreeting::Kind0 { blob, .. } = &mut corrupt {
            blob.0[0] ^= 1;
        }
        assert!(matches!(
            attempts.request_state(|| 0, |_| Ok(corrupt), |_, _| true),
            Some(Err(NodeError::L1HashMismatch { .. }))
        ));
    }
}
