use hl_node::{
    cli::{self, CliAction},
    node_runtime::{self, Command},
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let args: Vec<_> = line.split_ascii_whitespace().collect();
        let cli = match cli::parse_args(args.iter().copied()) {
            Ok(CliAction::Command(c)) => c.output_settings.unwrap().serve_evm_rpc.to_string(),
            Err(cli::CliError::UnknownOption(_)) => "unknown".into(),
            other => format!("{other:?}"),
        };
        let runtime = match node_runtime::parse_args(&args) {
            Ok(c) => match c.command {
                Command::RunNonValidator { output } | Command::RunValidator { output } => {
                    output.serve_evm_rpc.to_string()
                }
                other => panic!("{other:?}"),
            },
            Err(e) => e.to_string(),
        };
        println!("{cli}\t{runtime}");
    }
}
