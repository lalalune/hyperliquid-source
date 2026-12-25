use node_runtime::parse_args;

#[test]
fn no_child_at_eof_precedes_pending_and_required_options() {
    let mut misses = 0;
    for prefix in [
        &[][..],
        &["--chain=Local"],
        &["--chain=bad"],
        &["--key=label"],
        &["--chain", "--key=label"],
        &["--key", "--chain=Local"],
    ] {
        for last in [&[][..], &["--chain"], &["--key"]] {
            for marker in [&[][..], &["--"]] {
                let args = [prefix, last, marker].concat();
                let error = parse_args(&args).unwrap_err().to_string();
                println!("{args:?} => {error}");
                misses += usize::from(!error.ends_with("missing subcommand"));
            }
        }
    }
    assert_eq!(misses, 0);
}
