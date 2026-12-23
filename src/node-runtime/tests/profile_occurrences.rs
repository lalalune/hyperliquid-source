use node_runtime::parse_args;

#[test]
fn callbacks_visit_all_values_before_the_duplicate_check() {
    let mut misses = 0;
    for (key, good, bad, diagnostic) in [
        (
            "commission-bps",
            "18446744073709551615",
            "18446744073709551616",
            "invalid u64",
        ),
        ("disable-delegations", "false", "False", "invalid bool"),
        ("node-ip", "127.0.0.1", "127.0.0.256", "NodeIpParseError"),
        (
            "signer",
            "0202020202020202020202020202020202020202",
            "xyz",
            "invalid address",
        ),
    ] {
        let option = format!("--{key}");
        for index in 0..4 {
            let mut values = [good; 3];
            if index < 3 {
                values[index] = bad;
            }
            let middle = format!("{option}={}", values[1]);
            let args = [
                "--chain=Local",
                "change-validator-profile",
                "state",
                &option,
                values[0],
                &middle,
                &option,
                values[2],
            ];
            let error = parse_args(&args).unwrap_err().to_string();
            let expected = if index == 3 {
                "more than once"
            } else {
                diagnostic
            };
            println!("{key} invalid={index:?} expected={expected} got={error}");
            misses += usize::from(!error.contains(expected));
        }
    }
    assert_eq!(misses, 0);
}

#[test]
fn scan_errors_precede_callbacks_and_first_bad_value_wins() {
    let args = [
        "--chain=Local",
        "change-validator-profile",
        "state",
        "--commission-bps=x",
        "--commission-bps=y",
        "--unknown",
    ];
    assert!(
        parse_args(&args)
            .unwrap_err()
            .to_string()
            .contains("Found argument")
    );
    assert!(
        parse_args(&args[..5])
            .unwrap_err()
            .to_string()
            .ends_with(": x")
    );
}
