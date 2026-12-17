use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn address_callbacks_check_the_full_input_and_keep_the_original_value() {
    let digits = "aB".repeat(20);
    for (command, option, required) in [
        ("delegate", "validator", "--wei=1"),
        (
            "change-validator-profile",
            "signer",
            "--abci-state-fln=fixture",
        ),
    ] {
        let parse = |value: &str| {
            parse_args([
                "--chain=Testnet",
                command,
                required,
                &format!("--{option}={value}"),
            ])
        };
        for value in [
            digits.clone(),
            format!("0x000{digits}"),
            format!("0{digits}"),
        ] {
            let CliAction::Command(cmd) = parse(&value).unwrap() else {
                panic!()
            };
            assert_eq!(cmd.values[option], value);
        }
        for value in [
            digits[1..].to_string(),
            format!("1{digits}"),
            format!("0X{digits}"),
            format!("{}g", &digits[1..]),
            format!("é{}", &digits[1..]),
        ] {
            assert_eq!(
                parse(&value),
                Err(CliError::InvalidAddress { option, value })
            );
        }
    }
}
