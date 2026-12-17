//! Adversarial and #115 boundary tests for `node115-startup-output`.
use node115_startup_output::{OutputSettings, ReplicaStyle, StyleError};

#[test]
fn replica_style_strict_case_and_whitespace_rejection() {
    assert_eq!(ReplicaStyle::parse_bytes(b"actions"), Ok(ReplicaStyle::Actions));
    assert_eq!(
        ReplicaStyle::parse_bytes(b"actions-and-responses"),
        Ok(ReplicaStyle::ActionsAndResponses)
    );
    assert_eq!(
        ReplicaStyle::parse_bytes(b"recent-actions"),
        Ok(ReplicaStyle::RecentActions)
    );
    for bad in [
        b"" as &[u8],
        b"Actions",
        b"ACTIONS",
        b" actions",
        b"actions ",
        b"actions\n",
        b"actions\0",
        b"actions_and_responses",
    ] {
        assert_eq!(ReplicaStyle::parse_bytes(bad), Err(StyleError::Unrecognized));
    }
}

#[test]
fn conflicting_stream_flags_truth_table_and_missing_style() {
    for (batch, block_info, expected_conflict) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        let s = OutputSettings::read(
            |name| match name {
                "batch-by-block" => batch,
                "stream-with-block-info" => block_info,
                _ => false,
            },
            |name| (name == "replica-cmds-style").then_some(b"actions".as_slice()),
        )
        .unwrap();
        assert_eq!(s.conflicting_stream_flags(), expected_conflict);
    }
    assert_eq!(
        OutputSettings::read(|_| false, |_| None),
        Err(StyleError::Missing)
    );
}

#[test]
fn enabled_writer_names_preserves_exact_seven_writer_order() {
    let s = OutputSettings::read(
        |name| {
            matches!(
                name,
                "write-trades"
                    | "write-raw-book-diffs"
                    | "write-misc-events"
                    | "write-system-and-core-writer-actions"
            )
        },
        |name| match name {
            "write-user-clearinghouse-states" => Some(b"/tmp/ch".as_slice()),
            "replica-cmds-style" => Some(b"recent-actions".as_slice()),
            _ => None,
        },
    )
    .unwrap();
    let names: Vec<&str> = s.enabled_writer_names().collect();
    assert_eq!(
        names,
        vec![
            "node_trades",
            "node_raw_book_diffs",
            "misc_events",
            "system_and_core_writer_actions",
        ]
    );
    assert_eq!(s.user_clearinghouse_states.as_deref(), Some(b"/tmp/ch".as_slice()));
}
