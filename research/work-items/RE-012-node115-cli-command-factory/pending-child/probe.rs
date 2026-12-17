use hl_node::cli::{CliAction, CliError, parse_args};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (key, args) = line.split_once(' ').unwrap();
        match parse_args(args.split_ascii_whitespace()) {
            Ok(CliAction::Command(c)) => println!("value {}", c.values[key]),
            Ok(CliAction::CommandHelp(c)) => println!("help {}", c.as_str()),
            Ok(CliAction::CommandVersion(c)) => println!("version {}", c.as_str()),
            Err(CliError::MissingOptionValue(name)) => println!("missing {name}"),
            Err(CliError::UnknownOption(name)) => println!("unknown {name}"),
            other => println!("{other:?}"),
        }
    }
}
