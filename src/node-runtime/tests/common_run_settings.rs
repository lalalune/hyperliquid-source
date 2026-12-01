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
