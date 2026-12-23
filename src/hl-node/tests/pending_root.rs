use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn root_display_beats_a_pending_string() {
    let mut misses = 0;
    for (token, expected) in [
        ("-h", CliAction::Help),
        ("-hV", CliAction::Help),
        ("-V", CliAction::Version),
        ("-Vh", CliAction::Version),
        ("--help", CliAction::Help),
        ("--help=ignored", CliAction::Help),
        ("--version", CliAction::Version),
        ("--version=ignored", CliAction::Version),
    ] {
        let actual = parse_args(["--key", token, "run-validator"]);
        println!("--key {token} run-validator => {actual:?}");
        misses += usize::from(actual != Ok(expected));
    }
    assert_eq!(misses, 0);
}

#[test]
fn unknown_shorts_cannot_fill_root_values() {
    let mut misses = 0;
    for option in ["--chain", "--key"] {
        for token in ["-1", "-x", "-vV", "-xh", "-λ"] {
            let mut args = vec![option, token, "run-validator"];
            if option == "--key" {
                args.insert(0, "--chain=Testnet");
            }
            let first = token.chars().nth(1).unwrap();
            let reason = format!(
                "Found argument '-{first}' which wasn't expected, or isn't valid in this context"
            );
            let front =
                parse_args(args.iter().copied()) == Err(CliError::UnknownOption(token.into()));
            let back =
                node_runtime::parse_args(&args).is_err_and(|err| err.to_string().contains(&reason));
            println!("{args:?} short miss frontend={front} runtime={back}");
            misses += usize::from(!front) + usize::from(!back);
        }
    }
    assert_eq!(misses, 0);
}

#[test]
fn inline_root_values_and_lone_dash_are_data() {
    for token in ["-h", "-V", "-vV", "--version", "--help"] {
        let inline = format!("--key={token}");
        let args = ["--chain=Testnet", &inline, "run-validator"];
        let CliAction::Command(cmd) = parse_args(args).unwrap() else {
            panic!()
        };
        assert_eq!(cmd.key.as_deref(), Some(token));
        assert_eq!(
            node_runtime::parse_args(&args).unwrap().key.as_deref(),
            Some(token)
        );
        assert_eq!(
            parse_args([&format!("--chain={token}")[..], "run-validator"]),
            Err(CliError::InvalidChain(token.into()))
        );
    }
    let args = ["--chain=Testnet", "--key", "-", "run-validator"];
    let CliAction::Command(cmd) = parse_args(args).unwrap() else {
        panic!()
    };
    assert_eq!(cmd.key.as_deref(), Some("-"));
    assert_eq!(
        node_runtime::parse_args(&args).unwrap().key.as_deref(),
        Some("-")
    );
}
