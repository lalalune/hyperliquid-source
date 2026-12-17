use node_runtime::{Command, parse_args};

#[test]
fn action_dispatch_receives_only_the_action_record() {
    let args = ["--chain=Local", "send-signed-action", "--action", "42"];
    let cmd = parse_args(&args).unwrap().command;
    assert_eq!(cmd.parse_action::<u64>(), Some(42));
    for extra in ["--wei=1", "--msg=a", "--undelegate", "--staking-withdrawal"] {
        let mut mixed = args.to_vec();
        mixed.push(extra);
        let error = parse_args(&mixed).unwrap_err().to_string();
        assert!(error.contains("Found argument"), "{error}");
    }
}

#[test]
fn snapshot_switches_are_local_and_counted_by_name() {
    let parse = |name, suffix: &[&str]| {
        let mut args = vec!["--chain=Local", name, "--abci-state-fln=a", "--out-fln=b"];
        args.extend_from_slice(suffix);
        parse_args(&args)
    };
    let snapshots = "compute-l4-snapshots";
    let flags = ["--include-users=false", "--include-trigger-orders"];
    assert_eq!(
        parse(snapshots, &flags).unwrap().command,
        Command::ComputeL4Snapshots {
            abci_state_fln: "a".into(),
            out_fln: "b".into(),
            include_users: true,
            include_trigger_orders: true,
        }
    );
    assert!(parse("compute-referrer-states", &flags).is_err());
    for suffix in [
        &["--include-users", "--include-users=false"][..],
        &["--include-users", "false"],
        &["--out-fln=c"],
    ] {
        assert!(parse(snapshots, suffix).is_err());
    }
}
