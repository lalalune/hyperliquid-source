use hl_node::{
    cli::{self, CliAction, CliError},
    node_runtime::{self, Command},
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let args: Vec<_> = line.split_ascii_whitespace().collect();
        let front = match cli::parse_args(args.iter().copied()) {
            Ok(CliAction::Command(c)) => {
                let mut parts: Vec<_> = c.values.into_values().collect();
                parts.extend(c.flags);
                parts.join(",")
            }
            Err(CliError::MissingOptionValue(_)) => "missing".into(),
            Err(CliError::UnknownOption(_)) => "unknown".into(),
            Err(CliError::RepeatedOption(_)) => "repeat".into(),
            other => format!("{other:?}"),
        };
        let runtime = match node_runtime::parse_args(&args) {
            Ok(c) => match c.command {
                Command::TranslateAbciState { in_fln, out_fln } => format!("{in_fln},{out_fln}"),
                Command::SendSignedAction { action, .. } => action,
                Command::CheckReachability { abci_state_fln } => abci_state_fln,
                Command::ComputeReferrerStates {
                    abci_state_fln,
                    out_fln,
                } => format!("{abci_state_fln},{out_fln}"),
                Command::ComputeL4Snapshots {
                    abci_state_fln,
                    out_fln,
                    include_users,
                    include_trigger_orders,
                } => {
                    let mut parts = vec![abci_state_fln, out_fln];
                    if include_trigger_orders {
                        parts.push("include-trigger-orders".into());
                    }
                    if include_users {
                        parts.push("include-users".into());
                    }
                    parts.join(",")
                }
                Command::ApproveNonExpiringAgent { max: false } => String::new(),
                other => format!("{other:?}"),
            },
            Err(e) => {
                let s = e.to_string();
                if s.contains("Found argument") {
                    "unknown".into()
                } else if s.contains("more than once") {
                    "repeat".into()
                } else if s.contains("missing value") {
                    "missing".into()
                } else {
                    s
                }
            }
        };
        println!("{front}\t{runtime}");
    }
}
