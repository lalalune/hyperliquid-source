//! Node 115 declares `key: Option<String>` with a long flag on its top-level
//! arguments (RE-012-node115-cli-structopt-derive). It belongs before the
//! subcommand, like `--chain`.
use hl_node::cli::{CliAction, CliError, parse_args};

fn key_of(args: &[&str]) -> Result<Option<String>, CliError> {
    match parse_args(args.iter().copied())? {
        CliAction::Command(cmd) => Ok(cmd.key),
        other => panic!("expected a command, got {other:?}"),
    }
}

#[test]
fn key_is_an_optional_top_level_value() {
    assert_eq!(key_of(&["--chain", "Local", "print-address"]), Ok(None));
    for args in [
        &["--chain", "Local", "--key", "0xab", "print-address"][..],
        &["--key=0xab", "--chain=Local", "print-address"],
    ] {
        assert_eq!(key_of(args), Ok(Some("0xab".into())), "{args:?}");
        let runtime = node_runtime::parse_args(args).unwrap();
        assert_eq!(runtime.key.as_deref(), Some("0xab"), "{args:?}");
    }
}

#[test]
fn key_errors_follow_the_option_rules() {
    assert_eq!(
        key_of(&["--chain=Local", "--key", "a", "--key=b", "print-address"]),
        Err(CliError::RepeatedOption("key".into()))
    );
    assert_eq!(
        key_of(&["--chain=Local", "--key"]),
        Err(CliError::MissingOptionValue("key".into()))
    );
    assert_eq!(
        key_of(&["--chain=Local", "print-address", "--key=a"]),
        Err(CliError::UnknownOption("--key=a".into()))
    );
    for args in [
        &["--chain=Local", "--key", "a", "--key=b", "print-address"][..],
        &["--chain=Local", "--key"],
        &["--chain=Local", "print-address", "--key=a"],
    ] {
        assert!(node_runtime::parse_args(args).is_err(), "{args:?}");
    }
}
