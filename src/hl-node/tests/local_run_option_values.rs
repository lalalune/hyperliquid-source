use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn local_run_values_do_not_consume_the_next_switch() {
    for mode in ["run-validator", "run-non-validator"] {
        for key in ["data-dir", "http-bind", "loopback-listen", "loopback-peers"] {
            let option = format!("--{key}");
            let args = ["--chain", "Testnet", mode, &option, "--dry-run"];
            assert_eq!(
                parse_args(args),
                Err(CliError::MissingOptionValue(key.into())),
                "{args:?}"
            );
        }
    }
}

#[test]
fn repeated_local_run_values_are_not_last_wins() {
    for (key, first, second) in [
        ("data-dir", "/tmp/a", "/tmp/b"),
        ("http-bind", "127.0.0.1:1", "127.0.0.1:2"),
        ("loopback-peers", "127.0.0.2", "127.0.0.3"),
    ] {
        let attached = format!("--{key}={first}");
        let separate = format!("--{key}");
        let args = ["--chain=Testnet", "run-non-validator", &attached, &separate, second];
        assert_eq!(
            parse_args(args),
            Err(CliError::RepeatedOption(key.into())),
            "{args:?}"
        );
    }
}

#[test]
fn attached_and_plain_local_run_values_still_parse() {
    let CliAction::Command(cmd) = parse_args([
        "--chain=Testnet",
        "run-non-validator",
        "--data-dir=-data",
        "--loopback-peers",
        "127.0.0.2,127.0.0.3",
        "--dry-run",
    ])
    .unwrap() else {
        panic!("expected a command")
    };
    assert_eq!(cmd.values.get("data-dir").map(String::as_str), Some("-data"));
    assert_eq!(
        cmd.values.get("loopback-peers").map(String::as_str),
        Some("127.0.0.2,127.0.0.3")
    );
    assert!(cmd.flags.contains("dry-run"));
}
