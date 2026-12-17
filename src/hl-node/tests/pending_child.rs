use hl_node::cli::{CliAction, CliError, Subcommand, parse_args};

#[test]
fn pending_child_values_preserve_scan_errors_and_command_actions() {
    for (sub, option) in [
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
fn required_values_are_positional_not_options() {
    for (sub, option) in [(Subcommand::SendSignedAction, "--action"), (Subcommand::StakingDeposit, "--wei")] {
        assert_eq!(
            parse_args(["--chain=Testnet", sub.as_str(), option, "1"]),
            Err(CliError::UnknownOption(option.into()))
        );
    }    // A lone "-" is a value; "-1" is a value only after "--".
    let deposit = |tail: &[&str]| parse_args(["--chain=Testnet", "staking-deposit"].into_iter().chain(tail.iter().copied()));
    assert!(matches!(deposit(&["-"]), Err(CliError::InvalidU64 { value, .. }) if value == "-"));
    assert_eq!(deposit(&["-1"]), Err(CliError::UnknownOption("-1".into())));
    assert!(matches!(deposit(&["--", "-1"]), Err(CliError::InvalidU64 { value, .. }) if value == "-1"));
    let CliAction::Command(cmd) = deposit(&["--", "5"]).unwrap() else { panic!() };
    assert_eq!(cmd.values["wei"], "5");
}

#[test]
fn attached_switch_spelling_is_a_path_but_separate_switch_is_not() {
    let parse = |suffix: &[&str]| {
        parse_args(
            ["--chain=Testnet", "compute-l4-snapshots", "b"]
                .into_iter()
                .chain(suffix.iter().copied()),
        )
    };
    // "b" fills <abci-state-fln>; a switch never fills a positional.
    assert_eq!(parse(&["--include-users"]), Err(CliError::MissingArgument("out-fln")));
    let CliAction::Command(cmd) = parse(&["--include-users", "c"]).unwrap() else {
        panic!("expected snapshot command")
    };
    assert_eq!(cmd.values["abci-state-fln"], "b");
    assert_eq!(cmd.values["out-fln"], "c");
    assert!(cmd.flags.contains("include-users"));
}
