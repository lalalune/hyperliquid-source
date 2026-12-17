use hl_node::cli::{CliAction, parse_args};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        match parse_args(line.split_ascii_whitespace()) {
            Ok(CliAction::Command(c)) => println!("{}", c.flags.into_iter().collect::<Vec<_>>().join(",")),
            Err(e) => println!("error {e}"),
            _ => panic!("unexpected action"),
        }
    }
}
