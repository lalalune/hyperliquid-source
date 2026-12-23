use node_runtime::parse_args;

#[test]
fn child_failures_escape_before_the_required_root_check() {
    let mut misses = 0;
    for (child, expected) in [
        (&["run-validator", "--unknown"][..], "Found argument"),
        (
            &["run-non-validator", "--write-trades", "--write-trades"],
            "more than once",
        ),
        (
            &["run-validator", "--replica-cmds-style=BAD"],
            "Matching variant",
        ),
        (
            &["run-non-validator", "--replica-cmds-style"],
            "missing value",
        ),
        (
            &["translate-abci-state", "input"],
            "missing required argument",
        ),
        (&["staking-deposit", "18446744073709551616"], "invalid u64"),
        (
            &["change-validator-profile", "state", "--node-ip=bad"],
            "NodeIpParseError",
        ),
        (
            &[
                "change-validator-profile",
                "state",
                "--commission-bps=x",
                "--commission-bps=2",
            ],
            "invalid u64",
        ),
    ] {
        for prefix in [&[][..], &["--chain=bad"], &["--chain=Local"]] {
            let args = [prefix, child].concat();
            let error = parse_args(&args).unwrap_err().to_string();
            println!("{args:?} expected={expected} actual={error}");
            misses += usize::from(!error.contains(expected));
        }
    }
    assert_eq!(misses, 0);
}

#[test]
fn successful_children_still_require_the_chain() {
    for child in [
        &["run-validator"][..],
        &["staking-deposit", "0"],
        &["translate-abci-state", "in", "out"],
    ] {
        assert!(
            parse_args(child)
                .unwrap_err()
                .to_string()
                .ends_with("The chain is required")
        );
        assert!(parse_args(&[&["--chain=Local"][..], child].concat()).is_ok());
    }
}
