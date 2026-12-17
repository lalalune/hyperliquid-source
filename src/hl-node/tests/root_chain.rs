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

#[test]
fn pending_chain_leaves_display_flags_at_the_root() {
    for (flag, expected) in [
        ("-V", CliAction::Version),
        ("--version", CliAction::Version),
        ("--version=false", CliAction::Version),
        ("-h", CliAction::Help),
        ("--help", CliAction::Help),
        ("--help=", CliAction::Help),
    ] {
        let args = ["--chain", flag, "run-validator"];
        assert_eq!(parse_args(args), Ok(expected), "{args:?}");
    }
}

#[test]
fn long_display_flags_use_the_name_before_the_first_equals() {
    use hl_node::cli::Subcommand::RunNonValidator;
    assert_eq!(parse_args(["--version="]), Ok(CliAction::Version));
    assert_eq!(parse_args(["--help=a=b"]), Ok(CliAction::Help));
    let child = |flag| parse_args(["--chain=bad", "run-non-validator", flag]);
    assert_eq!(
        child("--version=false"),
        Ok(CliAction::CommandVersion(RunNonValidator))
    );
    assert_eq!(
        child("--help="),
        Ok(CliAction::CommandHelp(RunNonValidator))
    );
    assert_eq!(
        child("--helper="),
        Err(CliError::UnknownOption("--helper=".into()))
    );
}

#[test]
fn pending_style_leaves_short_display_flags_with_the_child() {
    use hl_node::cli::Subcommand::RunValidator;
    let child = |flag| {
        parse_args([
            "--chain",
            "Testnet",
            "run-validator",
            "--replica-cmds-style",
            flag,
        ])
    };
    assert_eq!(child("-V"), Ok(CliAction::CommandVersion(RunValidator)));
    assert_eq!(child("-h"), Ok(CliAction::CommandHelp(RunValidator)));
}

#[test]
fn attached_display_text_is_still_a_chain_value() {
    for value in ["-V", "--version=false", "--help"] {
        let chain = format!("--chain={value}");
        assert_eq!(
            parse_args([&chain[..], "run-validator"]),
            Err(CliError::InvalidChain(value.into()))
        );
    }
    assert_eq!(
        parse_args(["--chain"]),
        Err(CliError::MissingOptionValue("chain".into()))
    );
    assert_eq!(
        parse_args(["--chain", "Testnet"]),
        Err(CliError::MissingSubcommand)
    );
}
