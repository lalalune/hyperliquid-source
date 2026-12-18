use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn writer_switches_record_presence_even_with_an_attached_suffix() {
    let writers = [
        ("write-trades", "node_trades"),
        ("write-fills", "node_fills"),
        ("write-raw-book-diffs", "node_raw_book_diffs"),
        ("write-order-statuses", "node_order_statuses"),
        ("write-misc-events", "misc_events"),
        ("write-hip3-oracle-updates", "hip3_oracle_updates"),
        (
            "write-system-and-core-writer-actions",
            "system_and_core_writer_actions",
        ),
    ];
    for mode in ["run-validator", "run-non-validator"] {
        for (name, writer) in writers {
            for suffix in ["", "=false", "=", "=true"] {
                let option = format!("--{name}{suffix}");
                let args = ["--chain", "Testnet", mode, &option, "--serve-info"];
                let CliAction::Command(c) = parse_args(args).unwrap() else {
                    panic!("expected a run command")
                };
                assert!(c.flags.contains(name));
                assert!(!c.values.contains_key(name));
                let output = c.output_settings.unwrap();
                assert_eq!(output.enabled_writer_names().collect::<Vec<_>>(), [writer]);
                assert!(output.serve_info);
                let runtime = node_runtime::parse_args(&args).unwrap();
                let other = match runtime.command {
                    node_runtime::Command::RunValidator { output }
                    | node_runtime::Command::RunNonValidator { output } => output,
                    _ => panic!("expected a run command"),
                };
                assert_eq!(output, other, "{option}");
            }
        }
    }
}

#[test]
fn suffix_handling_does_not_consume_a_separate_argument_or_a_value_option() {
    let run = ["--chain", "Testnet", "run-validator"];
    for tail in [
        &["--write-trades", "false"][..],
        &["--write-unknown=false"],
        &["--dry-run=false"],
    ] {
        assert!(matches!(
            parse_args(run.into_iter().chain(tail.iter().copied())),
            Err(CliError::UnknownOption(_) | CliError::UnexpectedArgument(_))
        ));
    }
    let CliAction::Command(c) = parse_args(
        run.into_iter()
            .chain(["--write-user-clearinghouse-states=false"]),
    )
    .unwrap() else {
        panic!("expected a run command")
    };
    assert_eq!(c.values["write-user-clearinghouse-states"], "false");
    assert!(c.flags.is_empty());
}
