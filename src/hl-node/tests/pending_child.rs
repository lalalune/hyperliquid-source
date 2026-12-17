use hl_node::cli::{CliAction, CliError, Subcommand, parse_args};

#[test]
fn pending_child_values_preserve_scan_errors_and_command_actions() {
    for (sub, option) in [
        (Subcommand::SendSignedAction, "--action"),
        (Subcommand::StakingDeposit, "--wei"),
        (Subcommand::ChangeValidatorProfile, "--name"),
        (Subcommand::RunValidator, "--replica-cmds-style"),
    ] {
        let parse = |next| parse_args(["--chain=Testnet", sub.as_str(), option, next]);
        assert_eq!(parse("--help"), Ok(CliAction::CommandHelp(sub)));
        assert_eq!(parse("--version"), Ok(CliAction::CommandVersion(sub)));
        assert_eq!(parse("--bad"), Err(CliError::UnknownOption("--bad".into())));
    }
}

#[test]
fn attached_switch_spelling_is_a_path_but_separate_switch_is_not() {
    let parse = |suffix: &[&str]| {
        parse_args(
            ["--chain=Testnet", "compute-l4-snapshots", "--out-fln=b"]
                .into_iter()
                .chain(suffix.iter().copied()),
        )
    };
    assert_eq!(
        parse(&["--abci-state-fln", "--include-users"]),
        Err(CliError::MissingOptionValue("abci-state-fln".into()))
    );
    let CliAction::Command(cmd) = parse(&["--abci-state-fln=--include-users"]).unwrap() else {
        panic!("expected snapshot command")
    };
    assert_eq!(cmd.values["abci-state-fln"], "--include-users");
    assert!(cmd.flags.is_empty());
}
