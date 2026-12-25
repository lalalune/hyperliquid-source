use node_runtime::parse_args;

#[test]
fn interrupted_chain_returns_to_the_root_option_table() {
    let mut misses = 0;
    for option in [
        "--serve-info",
        "--write-trades",
        "--unknown",
        "--unknown=Local",
    ] {
        for child in [
            &["run-validator"][..],
            &["run-non-validator", "--bad-child"],
        ] {
            for prefix in [&["--chain"][..], &["--chain=bad", "--chain"]] {
                let args = [prefix, &[option], child].concat();
                let error = parse_args(&args).unwrap_err().to_string();
                println!("{args:?} => {error}");
                misses +=
                    usize::from(!error.contains(&format!("unexpected top-level flag: {option}")));
            }
        }
        let attached = format!("--chain={option}");
        let error = parse_args(&[attached.as_str(), "run-validator"]).unwrap_err();
        assert!(error.to_string().contains("Matching variant"));
    }
    assert_eq!(misses, 0);
}
