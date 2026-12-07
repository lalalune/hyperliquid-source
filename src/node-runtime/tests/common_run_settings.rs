use node_runtime::ReplicaStyle;
use node_runtime::{Chain, Command, parse_args};

#[test]
fn both_run_commands_read_the_same_writer_and_rpc_options() {
    for name in ["run-non-validator", "run-validator"] {
        for spelling in ["--serve-evm-rpc", "--serve-eth-rpc"] {
            let parsed = parse_args(&[
                "--chain",
                "Testnet",
                name,
                spelling,
                "--write-fills",
                "--replica-cmds-style=recent-actions",
            ])
            .unwrap();
            assert_eq!(parsed.chain, Chain::Testnet);
            let output = match (name, parsed.command) {
                ("run-validator", Command::RunValidator { output })
                | ("run-non-validator", Command::RunNonValidator { output }) => output,
                (_, other) => panic!("unexpected command {other:?}"),
            };
            assert!(output.serve_evm_rpc);
            assert_eq!(
                output.enabled_writer_names().collect::<Vec<_>>(),
                ["node_fills"]
            );
            assert_eq!(output.replica_style, ReplicaStyle::RecentActions);
        }
    }
}

#[test]
fn an_unrelated_flag_does_not_enable_rpc() {
    let parsed = parse_args(&["--chain", "Testnet", "run-non-validator", "--serve-info"]).unwrap();
    let Command::RunNonValidator { output } = parsed.command else {
        panic!()
    };
    assert!(!output.serve_evm_rpc);
    assert!(output.serve_info);
    assert_eq!(output.replica_style, ReplicaStyle::Actions);
}

#[test]
fn rpc_switches_reject_explicit_values_in_both_run_modes() {
    for command in ["run-non-validator", "run-validator"] {
        for flag in ["--serve-evm-rpc", "--serve-eth-rpc"] {
            for value in ["false", "true", ""] {
                let inline = format!("{flag}={value}");
                for suffix in [&[inline.as_str()][..], &[flag, value][..]] {
                    let mut args = vec!["--chain", "Testnet", command];
                    args.extend_from_slice(suffix);
                    let error = parse_args(&args).expect_err("RPC switch takes no value");
                    assert!(error.to_string().contains(flag), "{error}");
                }
            }
        }
    }
}
