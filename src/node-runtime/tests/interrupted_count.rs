use node_runtime::parse_args;

#[test]
fn interruptions_count_but_only_supplied_values_are_validated() {
    let mut misses = 0;
    for count in [1, 2] {
        for value in ["Local", "Mainnet", "local", ""] {
            let attached = format!("--chain={value}");
            for spelling in [&[attached.as_str()][..], &["--chain", value]] {
                for child in [&["run-validator"][..], &["run-validator", "--bad-child"]] {
                    let mut args = vec!["--chain"; count];
                    args.extend_from_slice(spelling);
                    args.extend_from_slice(child);
                    let expected = if child.len() > 1 {
                        "Found argument '--bad-child'".to_owned()
                    } else if matches!(value, "Local" | "Mainnet") {
                        "more than once".to_owned()
                    } else {
                        format!("Matching variant not found for --chain: {value:?}")
                    };
                    let result = parse_args(&args).unwrap_err().to_string();
                    println!("{args:?} expected={expected} actual={result}");
                    misses += usize::from(!result.contains(&expected));
                }
            }
        }
    }
    assert!(parse_args(&["--chain", "Local", "run-validator"]).is_ok());
    assert!(
        parse_args(&["--chain=--chain", "run-validator"])
            .unwrap_err()
            .to_string()
            .contains("\"--chain\"")
    );
    assert!(
        parse_args(&["--chain", "--chain"])
            .unwrap_err()
            .to_string()
            .contains("missing subcommand")
    );
    assert_eq!(misses, 0);
}
