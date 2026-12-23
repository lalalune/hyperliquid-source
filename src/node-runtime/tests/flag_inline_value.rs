//! Boolean switches take no inline value: `--undelegate=false` must be
//! rejected instead of silently turning the switch on.
use node_runtime::cli::{Command, parse_args};

const VALIDATOR: &str = "0x1111111111111111111111111111111111111111";

#[test]
fn switch_with_inline_value_is_rejected_not_turned_on() {
    assert!(parse_args(&[
        "--chain",
        "Testnet",
        "delegate",
        VALIDATOR,
        "100",
        "--undelegate=false",
    ])
    .is_err());
    assert!(parse_args(&[
        "--chain",
        "Testnet",
        "run-non-validator",
        "--write-trades=false",
    ])
    .is_err());
}

#[test]
fn plain_switch_still_turns_on() {
    let args = parse_args(&[
        "--chain",
        "Testnet",
        "delegate",
        VALIDATOR,
        "100",
        "--undelegate",
    ])
    .unwrap();
    assert!(matches!(
        args.command,
        Command::Delegate {
            undelegate: true,
            ..
        }
    ));
}
