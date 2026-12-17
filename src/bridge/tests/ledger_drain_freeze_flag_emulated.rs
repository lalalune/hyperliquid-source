//! Replays the rows of `ledger-drain-freeze-flag/oracle.tsv`: the window
//! `0x5488d7f..0x5488ed4` of `0x5486720` (and its panic path `0x5489204`),
//! interpreted by `tools/x86_115.py` over freeze tags, freeze heights and
//! block heights, including pairs across 2^32. The test compares
//! [`freeze_block`] with the drain's EDX, the panic and the global byte
//! `0x64ffe51` in every row.

use bridge::finalized_withdrawal::{freeze_block, FREEZE_HEIGHT_ASSERTION};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/ledger-drain-freeze-flag/oracle.tsv"
);
const LOCATION: &str = "l1/src/exchange/exchange.rs:607:17";

struct Row<'a> {
    scenario: &'a str,
    tag: u64,
    height: u64,
    freeze: u64,
    outcome: &'a str,
    collector: &'a str,
    drain: &'a str,
    globals: &'a str,
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("hex field")
}

fn rows() -> Vec<Row<'static>> {
    let mut lines = ORACLE.lines();
    let header: Vec<&str> = lines.next().expect("header").split('\t').collect();
    assert_eq!(
        header,
        [
            "scenario",
            "tag",
            "height",
            "freeze",
            "outcome",
            "helpers",
            "collector",
            "drain",
            "box0",
            "globals"
        ]
    );
    lines
        .map(|line| {
            let field: Vec<&str> = line.split('\t').collect();
            Row {
                scenario: field[0],
                tag: field[1].parse().expect("tag"),
                height: hex(field[2]),
                freeze: hex(field[3]),
                outcome: field[4],
                collector: field[6],
                drain: field[7],
                globals: field[9],
            }
        })
        .collect()
}

/// The binary tests only the low dword of the tag against 1
/// (`0x5488e79`), so tags 0 and 2 both read as `None`.
fn freeze_height(row: &Row<'_>) -> Option<u64> {
    (row.tag == 1).then_some(row.freeze)
}

/// A tagged row whose low dwords order differently from the full values.
/// Only such rows separate the 64-bit load and compare (`0x5488e82` and
/// `0x5488e86`, again at `0x5488eba` and `0x5488ebe`) from 32-bit ones.
fn low_dwords_disagree(row: &Row<'_>) -> bool {
    row.tag == 1 && (row.freeze as u32).cmp(&(row.height as u32)) != row.freeze.cmp(&row.height)
}

#[test]
fn freeze_flag_matches_every_interpreted_row() {
    let rows = rows();
    let mut panics = 0;
    let mut flagged = 0;
    for row in &rows {
        match freeze_block(freeze_height(row), row.height) {
            Err(message) => {
                panics += 1;
                assert_eq!(
                    row.outcome,
                    format!("panic:{message}@{LOCATION}"),
                    "{}",
                    row.scenario
                );
                assert_eq!(row.drain, "-", "{}", row.scenario);
                assert_eq!(row.globals, "0000000000000000", "{}", row.scenario);
            }
            Ok(flag) => {
                flagged += usize::from(flag);
                assert_eq!(row.outcome, "stop", "{}", row.scenario);
                let edx = format!("edx={:#x}", u8::from(flag));
                assert!(row.drain.ends_with(&edx), "{}", row.scenario);
                assert_eq!(
                    row.globals,
                    format!("00{:02x}000000000000", u8::from(flag)),
                    "{}",
                    row.scenario
                );
            }
        }
    }
    assert_eq!((rows.len(), panics, flagged), (60, 7, 5));
    assert_eq!(
        rows.iter().filter(|row| low_dwords_disagree(row)).count(),
        4
    );
    assert!(FREEZE_HEIGHT_ASSERTION.starts_with("assertion failed: "));
}

#[test]
fn drain_and_collector_receive_box_offset_0x7c0() {
    for row in rows() {
        assert!(row.collector.starts_with("box+0x7c0 "), "{}", row.scenario);
        if row.drain != "-" {
            assert!(row.drain.starts_with("box+0x7c0 "), "{}", row.scenario);
        }
    }
}
