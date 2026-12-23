//! `--batch-by-block` and `--stream-with-block-info` are mutually
//! exclusive aux-stream modes. The hl-node parser rejects the pair while
//! parsing; the node-runtime parser must not hand callers settings whose
//! aux writers assert the same invariant and panic.

use node_runtime::parse_args;

#[test]
fn both_run_commands_reject_conflicting_stream_flags() {
    for command in ["run-non-validator", "run-validator"] {
        let error = parse_args(&[
            "--chain",
            "Testnet",
            command,
            "--batch-by-block",
            "--stream-with-block-info",
        ])
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot set both batch_by_block and stream_with_block_info"),
            "{command}: {error}"
        );

        // Either mode on its own still parses.
        for flag in ["--batch-by-block", "--stream-with-block-info"] {
            assert!(
                parse_args(&["--chain", "Testnet", command, flag]).is_ok(),
                "{command} {flag}"
            );
        }
    }
}

#[test]
fn chain_errors_precede_the_stream_conflict() {
    // As in the hl-node parser, root chain validation runs first.
    let error = parse_args(&[
        "--chain",
        "bad",
        "run-non-validator",
        "--batch-by-block",
        "--stream-with-block-info",
    ])
    .unwrap_err();
    assert!(
        error.to_string().contains("Matching variant not found for --chain"),
        "{error}"
    );
}
