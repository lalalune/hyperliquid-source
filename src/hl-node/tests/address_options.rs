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

#[test]
fn validator_replaces_reader_details_with_the_same_variant() {
    for value in ["bad".to_owned(), "1".repeat(41), "g".repeat(40)] {
        let error = parse_args([
            "--chain=Testnet",
            "delegate",
            "--wei=1",
            "--validator",
            &value,
        ])
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("invalid value {value:?} for --validator: Parse CValidator")
        );
    }
}
