use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn exhausted_root_selects_the_help_diagnostic() {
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
                let result = parse_args(args.iter().copied());
                println!("{args:?} => {result:?}");
                misses += usize::from(result != Err(CliError::MissingSubcommand));
            }
        }
    }
    assert_eq!(misses, 0);
}

#[test]
fn pending_options_do_not_hide_an_explicit_action_or_trailing_error() {
    for name in ["--chain", "--key"] {
        assert_eq!(parse_args([name, "--help"]), Ok(CliAction::Help));
        assert_eq!(
            parse_args([name, "--", "--help"]),
            Err(CliError::UnexpectedArgument("--help".into()))
        );
    }
}
