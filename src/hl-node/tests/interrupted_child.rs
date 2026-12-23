use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn same_child_key_can_have_more_occurrences_than_values() {
    let mut misses = 0;
    for (key, good, bad) in [
        ("commission-bps", "42", "x"),
        ("node-ip", "127.0.0.1", "bad"),
        ("disable-delegations", "true", "True"),
        ("signer", "0202020202020202020202020202020202020202", "x"),
        ("name", "a", ""),
        ("description", "a", ""),
        ("replica-cmds-style", "actions", "bad"),
        ("write-user-clearinghouse-states", "a", ""),
    ] {
        let opt = format!("--{key}");
        let mut prefix = vec!["--chain=Local"];
        if matches!(
            key,
            "replica-cmds-style" | "write-user-clearinghouse-states"
        ) {
            prefix.push("run-non-validator");
        } else {
            prefix.extend(["change-validator-profile", "state"]);
        }
        let parse = |suffix: &[&str]| parse_args(prefix.iter().chain(suffix).copied());
        for value in [good, bad] {
            let attached = format!("{opt}={value}");
            for suffix in [
                vec![opt.as_str(), &attached],
                vec![&opt, &opt, value],
                vec![&attached, &opt],
                vec![&opt, &opt, &attached],
            ] {
                let err = parse(&suffix).unwrap_err();
                let pass = match &err {
                    CliError::RepeatedOption(k) => k == key && (value == good || value.is_empty()),
                    CliError::InvalidU64 {
                        option, value: v, ..
                    }
                    | CliError::InvalidBool {
                        option, value: v, ..
                    }
                    | CliError::InvalidAddress { option, value: v } => *option == key && v == bad,
                    CliError::InvalidNodeIp(v) => key == "node-ip" && v == bad,
                    CliError::InvalidReplicaStyle(v) => key == "replica-cmds-style" && v == bad,
                    _ => false,
                };
                println!("{prefix:?} {suffix:?} {err:?} pass={pass}");
                misses += usize::from(!pass);
            }
        }
        assert_eq!(
            parse(&[&opt, &opt]),
            Err(CliError::MissingOptionValue(key.into()))
        );
        assert!(matches!(
            parse(&[&opt, &opt, "--help"]),
            Ok(CliAction::CommandHelp(_))
        ));
        assert!(matches!(
            parse(&[&opt, &opt, "--version"]),
            Ok(CliAction::CommandVersion(_))
        ));
        assert!(matches!(
            parse(&[&opt, &opt, "--unknown"]),
            Err(CliError::UnknownOption(_))
        ));
    }
    assert_eq!(misses, 0);
}
