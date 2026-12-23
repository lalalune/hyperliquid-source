use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn pending_child_short_lookup_precedes_validation() {
    let mut failures = 0;
    for (command, names) in [
        (
            "run-validator",
            &["replica-cmds-style", "write-user-clearinghouse-states"][..],
        ),
        (
            "run-non-validator",
            &["replica-cmds-style", "write-user-clearinghouse-states"],
        ),
        (
            "change-validator-profile",
            &[
                "node-ip",
                "name",
                "description",
                "disable-delegations",
                "commission-bps",
                "signer",
            ],
        ),
    ] {
        for name in names {
            let option = format!("--{name}");
            for token in ["-1", "-x", "-xh", "-vV", "-λ"] {
                let mut args = vec!["--chain=Testnet", command];
                if command == "change-validator-profile" {
                    args.push("state");
                }
                args.extend([&option, token]);
                let cli = parse_args(args.iter().copied());
                let runtime = node_runtime::parse_args(&args);
                let first = token.chars().nth(1).unwrap();
                let reason = format!(
                    "Found argument '-{first}' which wasn't expected, or isn't valid in this context"
                );
                let front = matches!(&cli, Err(CliError::UnknownOption(t)) if t == token)
                    && cli.unwrap_err().to_string() == reason;
                let back = runtime.is_err_and(|e| e.to_string().contains(&reason));
                println!("{command} {option} {token} short miss frontend={front} runtime={back}");
                failures += usize::from(!front) + usize::from(!back);
            }
        }
    }
    println!("{failures} mismatches / 100 decisions");
    assert_eq!(failures, 0);
}

#[test]
fn separate_dash_and_attached_suffix_stay_values() {
    for (suffix, value) in [
        (&["--name", "-"][..], "-"),
        (&["--name=-x"], "-x"),
        (&["--name=-1"], "-1"),
    ] {
        let mut args = vec!["--chain=Testnet", "change-validator-profile", "state"];
        args.extend_from_slice(suffix);
        let CliAction::Command(cmd) = parse_args(args.iter().copied()).unwrap() else {
            panic!()
        };
        assert_eq!(cmd.values["name"], value);
        assert!(node_runtime::parse_args(&args).is_ok());
    }
}
