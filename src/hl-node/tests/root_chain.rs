use hl_node::cli::{CliAction, CliError, parse_args};
use hl_node::node_runtime;

#[test]
fn recursive_results_precede_the_parent_callback() {
    let args = ["--chain=bad", "run-validator", "--help"];
    assert!(matches!(parse_args(args), Ok(CliAction::CommandHelp(_))));
    let args = ["--chain=bad", "run-validator", "--replica-cmds-style=X"];
    assert_eq!(
        parse_args(args),
        Err(CliError::InvalidReplicaStyle("X".into()))
    );
    assert!(
        node_runtime::parse_args(&args)
            .unwrap_err()
            .to_string()
            .contains("replica-cmds-style")
    );
}

#[test]
fn chain_callbacks_precede_occurrence_limit() {
    for (last, error) in [
        ("Local", CliError::RepeatedOption("chain".into())),
        ("local", CliError::InvalidChain("local".into())),
    ] {
        let args = [
            "--chain=Sandbox",
            "--chain=Testnet",
            "--chain",
            last,
            "run-validator",
        ];
        assert_eq!(parse_args(args).unwrap_err(), error);
        assert!(
            node_runtime::parse_args(&args)
                .unwrap_err()
                .to_string()
                .ends_with(&error.to_string())
        );
    }
}
