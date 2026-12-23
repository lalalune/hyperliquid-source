use node_runtime::parse_args;

#[test]
fn interrupted_child_occurrences_share_values_and_count() {
    let mut misses = 0;
    for (key, good, bad, reason) in [
        ("commission-bps", "42", "x", "invalid u64"),
        ("node-ip", "127.0.0.1", "bad", "NodeIpParseError"),
        ("disable-delegations", "true", "True", "invalid bool"),
        (
            "signer",
            "0202020202020202020202020202020202020202",
            "x",
            "invalid address",
        ),
        ("name", "a", "", "more than once"),
        ("description", "a", "", "more than once"),
        ("replica-cmds-style", "actions", "bad", "Matching variant"),
        ("write-user-clearinghouse-states", "a", "", "more than once"),
    ] {
        let opt = format!("--{key}");
        let mut prefix = vec!["--chain=Local"];
        if matches!(
            key,
            "replica-cmds-style" | "write-user-clearinghouse-states"
        ) {
            prefix.push("run-validator");
        } else {
            prefix.extend(["change-validator-profile", "state"]);
        }
        for (value, expected) in [(good, "more than once"), (bad, reason)] {
            let attached = format!("{opt}={value}");
            for suffix in [
                vec![opt.as_str(), &attached],
                vec![&opt, &opt, value],
                vec![&attached, &opt],
                vec![&opt, &opt, &attached],
            ] {
                let mut args = prefix.clone();
                args.extend(suffix);
                let actual = parse_args(&args).unwrap_err().to_string();
                println!("{args:?} expected {expected} got {actual}");
                misses += usize::from(!actual.contains(expected));
            }
        }
        prefix.extend([opt.as_str(), &opt]);
        assert!(
            parse_args(&prefix)
                .unwrap_err()
                .to_string()
                .contains("missing value")
        );
        prefix.push("--unknown");
        assert!(
            parse_args(&prefix)
                .unwrap_err()
                .to_string()
                .contains("Found argument")
        );
    }
    assert_eq!(misses, 0);
}
