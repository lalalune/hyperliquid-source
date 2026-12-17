use hl_node::cli::{CliAction, CliError, parse_args};
use std::io::{self, BufRead};

fn main() {
    let (command, name, other) = match std::env::args().nth(1).as_deref() {
        Some("validator") => ("delegate", "validator", "--wei=1"),
        Some("signer") => (
            "change-validator-profile",
            "signer",
            "--abci-state-fln=fixture",
        ),
        _ => panic!(),
    };
    let option = format!("--{name}");
    for line in io::stdin().lock().lines() {
        let value = line.unwrap();
        let attached = format!("{option}={value}");
        for suffix in [vec![attached.as_str()], vec![option.as_str(), &value]] {
            match parse_args(
                ["--chain=Testnet", command, other]
                    .into_iter()
                    .chain(suffix),
            ) {
                Ok(CliAction::Command(cmd)) => {
                    assert_eq!(cmd.values[name], value);
                    println!("ok");
                }
                Err(e @ CliError::InvalidAddress { .. }) => {
                    let display = e.to_string();
                    let prefix = format!("invalid value {value:?} for {option}: ");
                    println!("{}", display.strip_prefix(&prefix).unwrap_or(&display));
                }
                other => panic!("{other:?}"),
            }
        }
    }
}
