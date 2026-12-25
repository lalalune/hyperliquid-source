use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn root_trailing_values_cannot_select_a_command_or_display_action() {
    let mut mismatches = 0;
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
            "--version=x",
            "-hV",
        ] {
            let args = [prefix, &["--", token, "--help"]].concat();
            let expected = CliError::UnexpectedArgument(token.into());
            let actual = parse_args(args.iter().copied());
            println!("{args:?} => {actual:?}");
            assert!(
                node_runtime::parse_args(&args)
                    .unwrap_err()
                    .to_string()
                    .ends_with(&expected.to_string())
            );
            mismatches += usize::from(actual != Err(expected));
        }
    }
    assert_eq!(mismatches, 0);
}

#[test]
fn root_marker_preserves_eof_and_does_not_cross_command_boundaries() {
    for prefix in [&[][..], &["--chain=Local"], &["--chain"], &["--key"]] {
        assert_eq!(
            parse_args([prefix, &["--"]].concat()),
            parse_args(prefix.iter().copied())
        );
    }
    assert_eq!(parse_args(["--help", "--"]), Ok(CliAction::Help));
    assert_eq!(
        parse_args(["run-validator", "--", "--help"]),
        Err(CliError::UnexpectedArgument("--help".into()))
    );
    assert_eq!(
        parse_args(["---", "run-validator"]),
        Err(CliError::UnknownOption("---".into()))
    );
    let Ok(CliAction::Command(cmd)) = parse_args(["--key=--", "--chain=Local", "run-validator"])
    else {
        panic!()
    };
    assert_eq!(cmd.key.as_deref(), Some("--"));
}
