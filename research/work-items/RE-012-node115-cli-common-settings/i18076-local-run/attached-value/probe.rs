use hl_node::cli::{parse_args, CliAction, CliError};

fn main() {
    let key = "replica-cmds-style";
    for mode in ["run-validator", "run-non-validator"] {
        for (token, separate, invalid) in [
            ("--replica-cmds-style=actions", false, false),
            ("--replica-cmds-style==actions", false, true),
            ("--replica-cmds-style", true, true),
        ] {
            for repeat in [false, true] {
                let mut args = vec!["--chain", "Testnet", mode, token];
                if separate {
                    args.push("=actions");
                }
                if repeat {
                    args.push("--replica-cmds-style=actions");
                }
                let class = match parse_args(args.iter().copied()) {
                    Ok(CliAction::Command(_)) if !invalid && !repeat => "ok",
                    Err(CliError::InvalidReplicaStyle(v)) if invalid && v == "=actions" => "invalid",
                    Err(CliError::RepeatedOption(k)) if !invalid && repeat && k == key => "repeat",
                    other => panic!("{args:?} {other:?}"),
                };
                println!("{args:?} {class}");
            }
        }
    }
}
