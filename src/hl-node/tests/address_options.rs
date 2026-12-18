use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn address_callbacks_check_the_full_input_and_keep_the_original_value() {
    let digits = "aB".repeat(20);
    for (command, option, required) in [
        ("delegate", "validator", "1"),
        (
            "change-validator-profile",
            "signer",
            "fixture",
        ),
    ] {
        // The validator is the first positional of delegate; the signer is a --long option.
        let parse = |value: &str| {
            let flag = format!("--{option}={value}");
            let args = if option == "validator" {
                ["--chain=Testnet", command, value, required]
            } else {
                ["--chain=Testnet", command, required, &flag]
            };
            parse_args(args)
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
            &value,
            "1",
        ])
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("invalid value {value:?} for --validator: Parse CValidator")
        );
    }
}

#[test]
fn signer_keeps_reader_precedence_and_decoder_relative_positions() {
    for (value, reason) in [
        ("0x".to_owned(), "string too short to be Address"),
        (format!("1é{}", "a".repeat(39)), "invalid Address"),
        (
            format!("é{}", "g".repeat(40)),
            "leading characters of Address string must be '0'",
        ),
        (
            format!("0x00 \tg{}", "a".repeat(37)),
            "Invalid character 'g' at position 2",
        ),
        (format!("0x0x{}", "a".repeat(38)), "Invalid input length"),
        (
            format!("0x00aé{}", "a".repeat(37)),
            "Invalid character 'é' at position 1",
        ),
        (format!("\r\n{}", "a".repeat(38)), "Invalid input length"),
    ] {
        let err = parse_args([
            "--chain=Testnet",
            "change-validator-profile",
            "fixture",
            "--signer",
            &value,
        ])
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("invalid value {value:?} for --signer: {reason}")
        );
    }
}
