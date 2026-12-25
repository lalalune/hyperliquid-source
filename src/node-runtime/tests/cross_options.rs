use node_runtime::parse_args;

#[test]
fn interrupted_root_names_are_counted_separately() {
    let mut misses = 0;
    for (bare, peer, valid) in [
        ("--chain", &["--key=label"][..], "--chain=Local"),
        ("--chain", &["--key", "label"], "--chain=Local"),
        ("--chain", &["--key="], "--chain=Local"),
        ("--key", &["--chain=Sandbox"], "--key=label"),
        ("--key", &["--chain", "Local"], "--key="),
    ] {
        let missing = format!("missing value for {bare}");
        let repeated = format!("'{bare}' was provided more than once");
        for (tail, reason) in [
            (&["run-validator"][..], missing.as_str()),
            (&[valid, "run-validator"], repeated.as_str()),
            (
                &["--bad", "run-validator"],
                "unexpected top-level flag: --bad",
            ),
            (
                &["run-validator", "--unknown"],
                "Found argument '--unknown'",
            ),
            (
                &["run-validator", "--replica-cmds-style=bad"],
                "replica-cmds-style",
            ),
            (&["staking-deposit", "X"], "invalid u64"),
        ] {
            let args = [&[bare][..], peer, tail].concat();
            let got = parse_args(&args).err().map(|err| err.to_string());
            if !got.as_deref().is_some_and(|s| s.contains(reason)) {
                println!("{args:?} => {got:?}, expected {reason}");
                misses += 1;
            }
        }
    }
    println!("30 cases, {misses} mismatches");
    assert_eq!(misses, 0);
}

#[test]
fn attached_names_stay_data_and_invalid_supplies_reach_the_callback() {
    let cmd = parse_args(&["--key=--chain", "--chain=Local", "run-validator"]).unwrap();
    assert_eq!(cmd.key.as_deref(), Some("--chain"));
    for args in [
        &["--chain=--key", "run-validator"][..],
        &["--chain", "--key=label", "--chain=--key", "run-validator"],
    ] {
        let err = parse_args(args).unwrap_err().to_string();
        assert!(
            err.contains("Matching variant not found for --chain: \"--key\""),
            "{err}"
        );
    }
}
