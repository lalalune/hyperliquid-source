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
