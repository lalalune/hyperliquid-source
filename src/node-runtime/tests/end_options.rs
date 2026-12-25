use node_runtime::parse_args;

#[test]
fn root_terminator_routes_the_next_token_to_the_empty_positional_table() {
    let mut misses = 0;
    for prefix in [
        &[][..],
        &["--chain=Local"],
        &["--chain=bad"],
        &["--chain", "Testnet", "--key=label"],
        &["--chain"],
        &["--key"],
    ] {
        for token in [
            "run-validator",
            "help",
            "--help",
            "-V",
            "--chain=Local",
            "--",
            "-",
            "",
        ] {
            let args = [prefix, &["--", token, "--help"]].concat();
            let error = parse_args(&args).unwrap_err().to_string();
            let expected = format!("Found argument '{token}' which wasn't expected");
            println!("{args:?} => {error}");
            misses += usize::from(!error.contains(&expected));
        }
    }
    assert_eq!(misses, 0);
}

#[test]
fn terminator_boundaries() {
    for prefix in [&[][..], &["--chain=Local"], &["--chain"], &["--key"]] {
        let error = |args: &[&str]| parse_args(args).unwrap_err().to_string();
        assert_eq!(error(&[prefix, &["--"]].concat()), error(prefix));
    }
    let args = ["--chain=Local", "--key=--", "run-validator", "--"];
    assert_eq!(parse_args(&args).unwrap().key.as_deref(), Some("--"));
    assert!(parse_args(&["--chain=Local", "---", "run-validator"]).is_err());
}
