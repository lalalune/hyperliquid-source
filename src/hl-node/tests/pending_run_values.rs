use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn pending_values_do_not_fall_back_or_consume_the_next_long_switch() {
    for mode in ["run-validator", "run-non-validator"] {
        for key in ["replica-cmds-style", "write-user-clearinghouse-states"] {
            let option = format!("--{key}");
            for next in [None, Some("--write-trades")] {
                let mut args = vec!["--chain", "Testnet", mode, &option];
                args.extend(next);
                let cli = parse_args(args.iter().copied());
                let runtime = node_runtime::parse_args(&args);
                assert!(
                    matches!(&cli, Err(CliError::MissingOptionValue(name)) if name == key)
                        && runtime.as_ref().is_err_and(|e| e.to_string().contains(key)),
                    "{args:?}: {cli:?}, {runtime:?}"
                );
            }
        }
    }
}

#[test]
fn omitted_empty_attached_and_separate_values_are_distinct() {
    for mode in ["run-validator", "run-non-validator"] {
        for (suffix, expected) in [
            (&[][..], None),
            (&["--write-user-clearinghouse-states="], Some("")),
            (
                &["--write-user-clearinghouse-states", "alice"],
                Some("alice"),
            ),
            (
                &["--write-user-clearinghouse-states=--write-trades"],
                Some("--write-trades"),
            ),
            (&["--replica-cmds-style", "recent-actions"], None),
        ] {
            let mut args = vec!["--chain", "Testnet", mode];
            args.extend_from_slice(suffix);
            args.push("--write-fills");
            let CliAction::Command(c) = parse_args(args.iter().copied()).unwrap() else {
                panic!("expected a command")
            };
            let output = c.output_settings.unwrap();
            assert_eq!(
                output.user_clearinghouse_states.as_deref(),
                expected.map(str::as_bytes)
            );
            assert_eq!(
                output.enabled_writer_names().collect::<Vec<_>>(),
                ["node_fills"]
            );
            let expected_style = if suffix.contains(&"recent-actions") {
                node_runtime::ReplicaStyle::RecentActions
            } else {
                node_runtime::ReplicaStyle::Actions
            };
            assert_eq!(output.replica_style, expected_style);
            match node_runtime::parse_args(&args).unwrap().command {
                node_runtime::Command::RunValidator { output: other }
                | node_runtime::Command::RunNonValidator { output: other } => {
                    assert_eq!(other, output)
                }
                _ => panic!("expected a run command"),
            }
        }
    }
}

#[test]
fn run_value_callbacks_precede_the_same_keys_count_check() {
    for mode in ["run-validator", "run-non-validator"] {
        for (key, first, second) in [
            ("replica-cmds-style", "actions", "recent-actions"),
            ("write-user-clearinghouse-states", "", "other"),
        ] {
            let attached = format!("--{key}={first}");
            let separate = format!("--{key}");
            let args = ["--chain=Testnet", mode, &attached, &separate, second];
            assert_eq!(parse_args(args), Err(CliError::RepeatedOption(key.into())));
            let error = node_runtime::parse_args(&args).unwrap_err().to_string();
            assert!(error.contains(key) && error.contains("more than once"));
        }
        for styles in [
            ["bad", "actions", "other"],
            ["actions", "bad", "actions"],
            ["actions", "recent-actions", "bad"],
        ] {
            let mut args = vec!["--chain=Testnet".to_owned(), mode.to_owned()];
            args.extend(styles.map(|value| format!("--replica-cmds-style={value}")));
            assert_eq!(
                parse_args(args.clone()),
                Err(CliError::InvalidReplicaStyle("bad".into()))
            );
            let error = node_runtime::parse_args(&args).unwrap_err().to_string();
            assert!(error.contains("Matching variant not found") && error.contains("bad"));
        }
    }
}
