// MIT. Compile the entire existing CLI against the locked node-runtime library.
#[allow(dead_code)]
#[path = "../../../src/hl-node/src/cli.rs"]
mod cli;
mod startup;

use cli::{CheckpointHandoff, CliAction, NonValidatorGossip, parse_args};
use net_utils::{GossipStatus, Hardfork};
use node_runtime::{Chain, LocalAbciCheckpoint, NodeError};
use node115_abci::state::{HardforkVersionError, StartupVersionError::*};
use startup::{Failure::*, Startup::*, select_local};
use std::{
    cell::Cell,
    future::ready,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

const DOC: &[u8] = include_bytes!("../../../artifacts/node/115/node_metadata.json");

fn prepared(chain: Chain) -> NonValidatorGossip<()> {
    let CliAction::Command(cmd) =
        parse_args(["--chain", chain.as_str(), "run-non-validator"]).unwrap()
    else {
        panic!()
    };
    let launch = cmd
        .prepare_non_validator(|_| Ok(Default::default()))
        .unwrap()
        .unwrap();
    let dir = std::env::temp_dir().join("no-override");
    assert!(!dir.exists());
    let mut bind = pin!(launch.bind_and_resolve(&dir, |_| ready(())));
    let Poll::Ready(result) = bind.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!()
    };
    result.unwrap()
}

fn state(version: u64, freeze: Option<u64>) -> LocalAbciCheckpoint {
    LocalAbciCheckpoint {
        height: 91,
        round: 808,
        hardfork_height: 17,
        hardfork: Hardfork {
            version,
            round: 303,
        },
        scheduled_freeze_height: freeze,
    }
}

#[test]
fn same_input_before_and_after_parent_check() {
    let node = prepared(Chain::Sandbox);
    let local = Some((Chain::Sandbox, state(109, Some(91))));
    let age = Duration::from_secs(840);
    let base = node
        .select_checkpoint(local, age, |_, _| panic!(), |_| panic!())
        .unwrap();
    let CheckpointHandoff::Fresh(old) = base else {
        panic!()
    };
    assert_eq!(old.hardfork.version, 110);
    let result = select_local(
        &node,
        local,
        age,
        |_, _| panic!(),
        |_| panic!(),
        || Ok(DOC.to_vec()),
        |doc, tag, flag| {
            assert_eq!((doc, tag, flag), (DOC, 1, 0));
            Ok(())
        },
    );
    assert_eq!(
        result,
        Err(Version(Mismatch(HardforkVersionError {
            state_version: 110,
            expected_version: 109
        })))
    );
    println!("same frozen input hv=109 -> base Fresh(110), continuation Mismatch(110,109)");
}

#[test]
fn released_status_uses_prepared_words_not_index_or_current_round() {
    for (chain, tag) in [(Chain::Sandbox, 1), (Chain::Testnet, 2)] {
        let node = prepared(chain);
        for (initial, freeze, age, hf_height, hf_round) in [
            (108, Some(91), 840, 91, 808),
            (109, None, 540, 17, 303),
            (109, Some(92), 540, 17, 303),
        ] {
            let result = select_local(
                &node,
                Some((chain, state(initial, freeze))),
                Duration::from_secs(age),
                |_, _| panic!(),
                |_| panic!(),
                || Ok(DOC.to_vec()),
                |doc, actual, flag| {
                    assert_eq!((doc, actual, flag), (DOC, tag, 0));
                    Ok(())
                },
            )
            .unwrap();
            let Local { checkpoint, status } = result else {
                panic!()
            };
            assert_eq!(
                status,
                GossipStatus {
                    hardfork_height: hf_height,
                    latest_height: 91,
                    hardfork: Hardfork {
                        version: 109,
                        round: hf_round
                    },
                    latest_consensus_round: None
                }
            );
            assert_eq!(checkpoint.round, 808);
            assert_eq!(
                checkpoint.scheduled_freeze_height,
                freeze.filter(|&h| h > 91)
            );
        }
    }
}

#[test]
fn wrong_field_width_saturation_and_failure_boundaries() {
    let node = prepared(Chain::Sandbox);
    let run = |s, doc: Result<Vec<u8>, String>, allow| {
        select_local(
            &node,
            Some((Chain::Sandbox, s)),
            Duration::ZERO,
            |_, _| panic!(),
            |_| panic!(),
            || doc,
            |_, _, _| if allow { Ok(()) } else { Err("refused".into()) },
        )
    };
    for (before, freeze, after) in [
        (108, None, 108),
        (115, None, 115),
        ((1 << 32) + 109, None, (1 << 32) + 109),
        (u64::MAX, Some(91), u64::MAX),
    ] {
        assert_eq!(
            run(state(before, freeze), Ok(DOC.to_vec()), true),
            Err(Version(Mismatch(HardforkVersionError {
                state_version: after,
                expected_version: 109
            })))
        );
    }
    let s = state(109, None);
    assert_eq!(
        run(s, Err("missing".into()), false),
        Err(Version(Metadata("missing".into())))
    );
    assert_eq!(
        run(s, Ok(DOC.to_vec()), false),
        Err(Version(ExpectedVersion("refused".into())))
    );
    assert!(matches!(
        run(s, Ok(DOC[..DOC.len() / 2].to_vec()), true),
        Err(Version(ExpectedVersion(_)))
    ));
}

#[test]
fn no_metadata_for_chain_error_missing_or_stale() {
    let node = prepared(Chain::Testnet);
    let check = |local, seconds| {
        select_local(
            &node,
            local,
            Duration::from_secs(seconds),
            |_, _| {
                Ok(Some(GossipStatus {
                    hardfork_height: 92,
                    latest_height: 93,
                    hardfork: Hardfork {
                        version: 109,
                        round: 808,
                    },
                    latest_consensus_round: None,
                }))
            },
            |_| panic!(),
            || panic!("early cache read"),
            |_, _, _| panic!(),
        )
    };
    assert_eq!(
        check(Some((Chain::Sandbox, state(109, None))), 0),
        Err(Selection(NodeError::Chain))
    );
    assert!(matches!(
        check(None, 0),
        Ok(CatchUp(CheckpointHandoff::Missing(_)))
    ));
    assert!(matches!(
        check(Some((Chain::Testnet, state(108, Some(91)))), 841),
        Ok(CatchUp(CheckpointHandoff::Stale(_)))
    ));
}

#[test]
fn one_nanosecond_past_extended_deadline_retry_then_read_once() {
    let node = prepared(Chain::Testnet);
    let queries = Cell::new(0);
    let age = Duration::new(840, 1);
    let result = select_local(
        &node,
        Some((Chain::Testnet, state(108, Some(91)))),
        age,
        |_, _| {
            queries.set(queries.get() + 1);
            Ok((queries.get() > 2).then_some(GossipStatus {
                hardfork_height: 91,
                latest_height: 91,
                hardfork: Hardfork {
                    version: 109,
                    round: 808,
                },
                latest_consensus_round: Some(999),
            }))
        },
        |_| {
            assert_eq!(queries.get(), 2);
            Ok(())
        },
        || {
            assert_eq!(queries.get(), 4);
            Ok(DOC.to_vec())
        },
        |doc, tag, flag| {
            assert_eq!((doc, tag, flag), (DOC, 2, 0));
            Ok(())
        },
    )
    .unwrap();
    let Local { status, .. } = result else {
        panic!()
    };
    assert_eq!(status.latest_consensus_round, None);
    assert_eq!(
        status.hardfork,
        Hardfork {
            version: 109,
            round: 808
        }
    );
}
