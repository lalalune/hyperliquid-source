use node_runtime::parse_args;

#[test]
fn root_string_occurrences_follow_scan_and_child_errors() {
    let mut misses = 0;
    for first in [&["--key"][..], &["--key=one"], &["--key", "one"]] {
        for second in [&["--key=two"][..], &["--key", "two"], &["--key="]] {
            for (tail, expected) in [
                (
                    &["run-validator"][..],
                    "'--key' was provided more than once",
                ),
                (
                    &["--unknown", "run-validator"],
                    "unexpected top-level flag: --unknown",
                ),
                (
                    &["run-validator", "--unknown"],
                    "Found argument '--unknown'",
                ),
                (
                    &["run-validator", "--replica-cmds-style=bad"],
                    "Matching variant",
                ),
            ] {
                let args = [&["--chain=Local"][..], first, second, tail].concat();
                let actual = parse_args(&args).unwrap_err().to_string();
                if !actual.contains(expected) {
                    println!("{args:?} => {actual}, expected {expected}");
                    misses += 1;
                }
            }
        }
    }
    println!("36 cases, {misses} mismatches");
    assert_eq!(misses, 0);
}

#[test]
fn pending_string_returns_unknown_long_names_to_root() {
    let mut misses = 0;
    for option in ["--unknown", "--unknown=a", "--key-extra", "--serve-info"] {
        let args = ["--chain=Local", "--key", option, "run-validator", "--bad"];
        let actual = parse_args(&args).unwrap_err().to_string();
        println!("{option} => {actual}");
        misses += usize::from(!actual.contains(&format!("unexpected top-level flag: {option}")));
        let attached = format!("--key={option}");
        let cmd = parse_args(&["--chain=Local", &attached, "run-validator"]).unwrap();
        assert_eq!(cmd.key.as_deref(), Some(option));
    }
    assert_eq!(misses, 0);
}
