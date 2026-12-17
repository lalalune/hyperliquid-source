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
