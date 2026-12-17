use hl_node::cli::{CliAction, parse_args};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let value = line.unwrap();
        for (command, name, other) in [
            ("delegate", "validator", "--wei=1"),
            (
                "change-validator-profile",
                "signer",
                "--abci-state-fln=fixture",
            ),
        ] {
            let option = format!("--{name}");
            let attached = format!("{option}={value}");
            for suffix in [vec![attached.as_str()], vec![option.as_str(), &value]] {
                let args = ["--chain=Testnet", command, other]
                    .into_iter()
                    .chain(suffix);
                match parse_args(args) {
                    Ok(CliAction::Command(cmd)) => {
                        assert_eq!(cmd.values[name], value);
                        print!("1");
                    }
                    Err(e) => {
                        assert!(e.to_string().contains(&option), "{e}");
                        print!("0");
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        println!();
    }
}
