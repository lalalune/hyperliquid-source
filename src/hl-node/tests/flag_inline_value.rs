//! Boolean switches take no inline value: `--undelegate=false` must be
//! rejected instead of silently turning the switch on.
use hl_node::cli::{CliAction, CliError, parse_args};

const VALIDATOR: &str = "0x1111111111111111111111111111111111111111";

#[test]
fn switch_with_inline_value_is_rejected_not_turned_on() {
    assert_eq!(
        parse_args([
            "--chain",
            "Testnet",
            "delegate",
            VALIDATOR,
            "100",
            "--undelegate=false",
        ]),
        Err(CliError::UnknownOption("--undelegate=false".to_string()))
    );
    assert_eq!(
        parse_args(["--chain", "Testnet", "run-non-validator", "--write-trades=false"]),
        Err(CliError::UnknownOption("--write-trades=false".to_string()))
    );
}

#[test]
fn plain_switch_still_turns_on() {
    let act = parse_args([
        "--chain",
        "Testnet",
        "delegate",
        VALIDATOR,
        "100",
        "--undelegate",
    ])
    .unwrap();
    let CliAction::Command(cmd) = act else {
        panic!("expected command");
    };
    assert!(cmd.flags.contains("undelegate"));
}
