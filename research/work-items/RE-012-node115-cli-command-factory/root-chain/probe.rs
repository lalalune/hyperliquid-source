use hl_node::{
    cli::{self, CliAction},
    node_runtime,
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let args: Vec<_> = line.split_ascii_whitespace().collect();
        let first = match cli::parse_args(args.iter().copied()) {
            Ok(CliAction::Command(c)) => format!("{:?}", c.chain),
            Err(e) => e.to_string(),
            other => panic!("{other:?}"),
        };
        let second = match node_runtime::parse_args(&args) {
            Ok(c) => format!("{:?}", c.chain),
            Err(e) => e
                .to_string()
                .strip_prefix("failed to parse hl-node args: ")
                .unwrap()
                .to_owned(),
        };
        println!("{first}\t{second}");
    }
}
