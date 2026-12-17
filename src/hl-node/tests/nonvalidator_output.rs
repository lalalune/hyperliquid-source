#![cfg(unix)]

use global_constants::AwsName;
use hl_node::cli::{CliAction, parse_args};
use node_runtime::{NodeError, aux::Step};
use node115_base::timespec_difference::Timestamp;
use std::{
    cell::Cell,
    fs,
    future::poll_fn,
    pin::pin,
    task::{Context, Poll, Waker},
};

#[test]
fn mode_two_opens_output_between_alerter_and_root_selection() {
    let now = "2024-02-29T23:59:59".parse().unwrap();
    for rpc in [false, true] {
        let home = std::env::temp_dir().join(format!("mode2-output-{}-{rpc}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let dir = home.join("hyperliquid_data");
        let data = home.join("data");
        let CliAction::Command(cmd) = parse_args([
            "--chain",
            "Sandbox",
            "run-non-validator",
            "--write-fills",
            "--batch-by-block",
            "--write-user-clearinghouse-states",
            "false",
            if rpc {
                "--serve-evm-rpc"
            } else {
                "--serve-info"
            },
        ])
        .unwrap() else {
            panic!("run command")
        };

        let bound = Cell::new(false);
        let visits = Cell::new(0);
        let future = cmd.start_non_validator_with_output(
            home.to_str().unwrap(),
            |_| unreachable!(),
            |_| {
                poll_fn(|_| {
                    if bound.replace(true) {
                        Poll::Ready(17)
                    } else {
                        Poll::Pending
                    }
                })
            },
            |path| {
                assert_eq!(path, dir.join("spawn_visor_time_lock_alerter"));
                assert!(!data.exists());
                Ok::<_, ()>(Some(true))
            },
            |_| visits.set(visits.get() + 1),
            AwsName::Ec,
            || {
                assert_eq!(visits.get(), 2);
                now
            },
            || unreachable!(),
            |columns| {
                assert!(rpc);
                assert!(
                    data.join("node_twap_statuses_by_block/hourly/20240229")
                        .is_dir()
                );
                assert!(!data.join("evm_block_and_receipts").exists());
                columns
            },
            |_| unreachable!(),
        );
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
        assert_eq!(visits.get(), 0);
        assert!(!data.exists());
        let Poll::Ready(Ok(Some((ready, mut output)))) = future.poll(&mut cx) else {
            panic!("mode 2 did not complete")
        };
        assert_eq!(ready.listener, 17);
        assert_eq!(output.rpc, rpc.then_some([23, 21, 22]));
        assert_eq!(
            output.user_clearinghouse_states.as_deref(),
            Some(b"false".as_slice())
        );
        assert!(
            output
                .steps
                .sample(
                    Step::BeginBlock(0),
                    &mut Timestamp::new(0, 0).unwrap(),
                    || unreachable!(),
                    || unreachable!()
                )
                .is_none()
        );
        let dirs = [
            "node_fills_by_block",
            "node_twap_statuses_by_block",
            "evm_block_and_receipts",
            "dex_user_clearinghouse_states",
        ];
        assert_eq!(output.writers.len(), dirs.len());
        for (w, name) in output.writers.iter().zip(dirs) {
            assert_eq!(w.stream.directory(), data.join(name).to_str().unwrap());
            assert!(data.join(name).join("hourly/20240229").is_dir());
        }
        // The hourly writer opens its file on first use or drop.
        drop(output);
        for name in dirs {
            assert!(data.join(name).join("hourly/20240229/23").is_file());
        }
        fs::remove_dir_all(&home).unwrap();
    }
}

#[test]
fn policy_failure_prevents_writes_but_missing_roots_follow_writes() {
    let home = std::env::temp_dir().join(format!("mode2-policy-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    for verified in [false, true] {
        let CliAction::Command(cmd) =
            parse_args(["--chain", "Mainnet", "run-non-validator"]).unwrap()
        else {
            panic!()
        };
        let future = cmd.start_non_validator_with_output(
            home.to_str().unwrap(),
            |_| {
                if verified {
                    Ok(Default::default())
                } else {
                    Err(NodeError::Config("policy".into()))
                }
            },
            |_| {
                assert!(verified);
                std::future::ready(())
            },
            |_| Ok::<_, ()>(None),
            |_| unreachable!(),
            AwsName::Ec,
            || "2024-02-29T23:59:59".parse().unwrap(),
            || unreachable!(),
            |_| unreachable!(),
            |_| unreachable!(),
        );
        let Poll::Ready(Err(err)) = pin!(future).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!()
        };
        if verified {
            assert!(matches!(err, NodeError::MissingConfigFln(_)));
            assert!(
                home.join("data/evm_block_and_receipts/hourly/20240229/23")
                    .is_file()
            );
        } else {
            assert_eq!(err, NodeError::Config("policy".into()));
            assert!(!home.join("data").exists());
        }
    }
    fs::remove_dir_all(home).unwrap();
}
