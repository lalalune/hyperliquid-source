use hl_node::cli::{CliAction, parse_args};

#[test]
fn snapshot_switches_keep_presence_without_binding_suffix_values() {
    let args = [
        "--chain=Testnet",
        "compute-l4-snapshots",
        "--abci-state-fln=in",
        "--include-users=false",
        "--include-trigger-orders=--help",
        "--out-fln=out",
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
    for (first, second, rejected) in [
        ("bad", "2", "bad"),
        ("2", "bad", "bad"),
        ("bad", "worse", "bad"),
    ] {
        let result = parse_args(prefix.into_iter().chain(["--wei", first, "--wei", second]));
        assert!(matches!(result, Err(CliError::InvalidU64 { value, .. }) if value == rejected));
    }
    assert_eq!(
        parse_args(prefix.into_iter().chain(["--wei=1", "--wei", "2"])),
        Err(CliError::RepeatedOption("wei".into()))
    );
    assert_eq!(
        parse_args([
            "--chain=Testnet",
            "change-validator-profile",
            "--unjailed=false",
            "--abci-state-fln=a",
            "--unjailed",
        ]),
        Err(CliError::RepeatedOption("unjailed".into()))
    );
}
