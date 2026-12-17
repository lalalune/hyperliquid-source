use hl_node::cli::{CliAction, CliError, Subcommand, parse_args};

#[test]
fn short_display_returns_before_the_next_character() {
    for suffix in ["V", "h", "=ignored", "x", "λ"] {
        assert_eq!(parse_args([format!("-h{suffix}")]), Ok(CliAction::Help));
        assert_eq!(parse_args([format!("-V{suffix}")]), Ok(CliAction::Version));
    }
    assert_eq!(
        parse_args(["delegate", "--wei", "-Vh"]),
        Ok(CliAction::CommandVersion(Subcommand::Delegate))
    );
    assert_eq!(parse_args(["--chain", "-hV"]), Ok(CliAction::Help));
    assert_eq!(
        parse_args(["print-address", "-hV"]),
        Ok(CliAction::CommandHelp(Subcommand::PrintAddress))
    );
}

#[test]
fn later_display_letters_do_not_override_an_unknown_first_name() {
    for token in ["-xh", "-vV", "--hV", "--helpV", "--versionh"] {
        assert_eq!(
            parse_args([token]),
            Err(CliError::UnknownOption(token.into()))
        );
    }
}
