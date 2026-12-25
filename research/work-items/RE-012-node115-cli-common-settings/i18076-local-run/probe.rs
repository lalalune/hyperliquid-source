// Offline source-only comparison. Never dispatch a parsed command.
use hl_node::{
    cli::{self, CliAction, CliError},
    node_runtime,
};

fn main() {
    let mut cases = 0;
    for mode in ["run-non-validator", "run-validator"] {
        let mut check = |suffix: &str, delivery: &str, runtime: &str| {
            let input = format!("--chain Testnet {mode} {suffix}");
            let args: Vec<_> = input.split_ascii_whitespace().collect();
            let left = match cli::parse_args(args.iter().copied()) {
                Ok(CliAction::Command(c)) => format!("{:?} {:?}", c.values, c.flags),
                Err(CliError::UnknownOption(k)) => format!("unknown {k}"),
                Err(CliError::MissingOptionValue(k)) => format!("missing {k}"),
                Err(CliError::RepeatedOption(k)) => format!("repeat {k}"),
                other => panic!("{input}: {other:?}"),
            };
            let right = match node_runtime::parse_args(&args) {
                Err(e) => e.to_string(),
                Ok(_) => String::from("ok"),
            };
            println!("{input}\t{left}\t{right}");
            assert_eq!(left, delivery, "{input}");
            assert_eq!(right, runtime, "{input}");
            cases += 1;
        };
        let unknown = |k: &str| {
            format!(
                "failed to parse hl-node args: Found argument '--{k}' which wasn't expected, or isn't valid in this context"
            )
        };
        for k in ["data-dir", "http-bind", "loopback-listen", "loopback-peers"] {
            let miss = unknown(k);
            for next in ["--dry-run", "--write-trades", "--no-such-key"] {
                check(
                    &format!("--{k} {next}"),
                    &format!("{{{k:?}: {next:?}}} {{}}"),
                    &miss,
                );
            }
            check(
                &format!("--{k}=-x --dry-run"),
                &format!("{{{k:?}: \"-x\"}} {{\"dry-run\"}}"),
                &miss,
            );
            check(&format!("--{k}"), &format!("missing {k}"), &miss);
            for first in [" ", "="] {
                for second in [" ", "="] {
                    check(
                        &format!("--{k}{first}127.0.0.2 --{k}{second}127.0.0.3"),
                        &format!("{{{k:?}: \"127.0.0.3\"}} {{}}"),
                        &miss,
                    );
                }
            }
        }
        for k in ["replica-cmds-style", "write-user-clearinghouse-states"] {
            let pending = format!("--{k}");
            check(
                &format!("{pending} --write-trades"),
                &format!("missing {k}"),
                &format!("failed to parse hl-node args: missing value for --{k}"),
            );
            check(
                &format!("{pending} --dry-run"),
                &format!("missing {k}"),
                &unknown("dry-run"),
            );
            check(
                &format!("{pending} --no-such-key"),
                "unknown --no-such-key",
                &unknown("no-such-key"),
            );
            check(
                &format!("{pending}=actions {pending} recent-actions"),
                &format!("repeat {k}"),
                &format!(
                    "failed to parse hl-node args: The argument '--{k}' was provided more than once, but cannot be used multiple times"
                ),
            );
            for local in ["data-dir", "http-bind", "loopback-listen", "loopback-peers"] {
                check(
                    &format!("{pending} --{local} x"),
                    &format!("missing {k}"),
                    &unknown(local),
                );
            }
        }
    }
    assert_eq!(cases, 104);
    println!(
        "{{\"cases\":{cases},\"parser_results\":{},\"mismatches_against_expected_pairs\":0}}",
        cases * 2
    );
}
