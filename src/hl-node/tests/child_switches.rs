use hl_node::cli::{CliAction, parse_args};

#[test]
fn snapshot_switches_keep_presence_without_binding_suffix_values() {
    let args = [
        "--chain=Testnet",
        "compute-l4-snapshots",
        "in",
        "--include-users=false",
        "--include-trigger-orders=--help",
        "out",
    ];
    let CliAction::Command(command) = parse_args(args).unwrap() else {
        panic!("expected snapshot command");
    };
    assert_eq!(command.flags.len(), 2);
    assert!(command.flags.contains("include-users"));
    assert!(command.flags.contains("include-trigger-orders"));
    assert_eq!(command.values.len(), 2);
    assert_eq!(command.values["out-fln"], "out");
    assert!(parse_args(args.into_iter().chain(["false"])).is_err());
}

#[test]
fn repeated_child_arguments_are_checked_after_their_values() {
    use hl_node::cli::CliError;
    let prefix = ["--chain=Testnet", "staking-deposit"];
    // <wei> is one positional: a second value fails while scanning, before validation.
    let result = parse_args(prefix.into_iter().chain(["bad"]));
    assert!(matches!(result, Err(CliError::InvalidU64 { value, .. }) if value == "bad"));
    for (first, second) in [("bad", "2"), ("2", "bad"), ("1", "2")] {
        assert_eq!(
            parse_args(prefix.into_iter().chain([first, second])),
            Err(CliError::UnexpectedArgument(second.into()))
        );
    }
    assert_eq!(
        parse_args([
            "--chain=Testnet",
            "change-validator-profile",
            "--unjailed=false",
            "a",
            "--unjailed",
        ]),
        Err(CliError::RepeatedOption("unjailed".into()))
    );
}
