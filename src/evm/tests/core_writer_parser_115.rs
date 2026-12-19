//! Replays the node #115 CoreWriter parser outcomes interpreted from `0x38bf120`
//! (`research/work-items/RE-011-i3918-corewriter-parser-emulation/cases.tsv`) against the
//! independently authored frame, payload and value rules in `evm::system`.
//!
//! Reads the TSV at test runtime via `std::fs`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use evm::system::{
    core_writer_action_values_admitted, decode_core_writer_action9, parse_core_writer_frame,
    split_core_writer_payload, CoreWriterFrameError,
};

fn cases_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-011-i3918-corewriter-parser-emulation/cases.tsv")
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Outcome class the Rust rules predict for one RawAction payload.
fn predict(raw: &[u8], disabled: &BTreeSet<(u8, u32)>) -> &'static str {
    let frame = match parse_core_writer_frame(raw, |v, a| disabled.contains(&(v, a))) {
        Ok(frame) => frame,
        Err(
            CoreWriterFrameError::LengthOutOfRange(_) | CoreWriterFrameError::HeaderTooShort(_),
        ) => return "reject-length",
        Err(_) => return "reject",
    };
    let admitted = if frame.action_id == 9 {
        decode_core_writer_action9(frame.payload).is_ok()
    } else {
        match split_core_writer_payload(frame.action_id, frame.payload) {
            Some(Ok(words)) => core_writer_action_values_admitted(frame.action_id, &words),
            _ => false,
        }
    };
    if admitted {
        "pushed"
    } else {
        "reject"
    }
}

#[test]
fn core_writer_parser_outcomes_match_node115_emulation() {
    let text = std::fs::read_to_string(cases_path()).expect("cases.tsv");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("name\traw_hex\tdisabled\tlog\toutcome\ttag\trust_frame_model")
    );
    let (mut checked, mut ignored_logs, mut pushed) = (0, 0, 0);
    let mut tags: BTreeMap<u32, String> = BTreeMap::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 7, "{line}");
        let (name, raw, outcome, tag) = (f[0], decode_hex(f[1]), f[4], f[5]);
        if f[3] != "-" && !f[3].starts_with("ctx58") {
            // Not a CoreWriter RawAction log (topics, emitter or data shape): returned untouched.
            assert_eq!(outcome, "returned", "{name}");
            ignored_logs += 1;
            continue;
        }
        let disabled: BTreeSet<(u8, u32)> = if f[2] == "-" {
            BTreeSet::new()
        } else {
            f[2].split(',')
                .map(|k| {
                    let (v, a) = k.split_once('.').unwrap();
                    (v.parse().unwrap(), a.parse().unwrap())
                })
                .collect()
        };
        assert_eq!(predict(&raw, &disabled), outcome, "{name}");
        if outcome == "pushed" {
            pushed += 1;
            let action = u32::from_be_bytes([0, raw[1], raw[2], raw[3]]);
            let seen = tags.entry(action).or_insert_with(|| tag.to_string());
            assert_eq!(seen, tag, "{name}: one element tag per action id");
        }
        checked += 1;
    }
    assert_eq!((checked, ignored_logs), (555, 5));
    assert_eq!(pushed, 286);
    // Observation: first byte of the pushed 0x128-byte element per action id (its meaning is not claimed).
    let expected: BTreeMap<u32, String> = [
        (1, "94"),
        (2, "b2"),
        (3, "a8"),
        (4, "c4"),
        (5, "c3"),
        (6, "bf"),
        (7, "c1"),
        (8, "c9"),
        (9, "87"),
        (10, "89"),
        (11, "8a"),
        (12, "cc"),
        (13, "cd"),
        (15, "be"),
        (16, "d3"),
        (17, "d5"),
    ]
    .into_iter()
    .map(|(a, t)| (a, t.to_string()))
    .collect();
    assert_eq!(tags, expected);
}

#[test]
fn core_writer_value_rules_boundaries() {
    let word = |v: u128, width: usize| -> Vec<u8> { v.to_be_bytes()[16 - width..].to_vec() };
    let bound = u128::from(evm::system::CORE_WRITER_SCALED_U64_BOUND);
    let a10 = |v| {
        let w = [word(1, 4), word(v, 8)];
        core_writer_action_values_admitted(10, &[&w[0], &w[1]])
    };
    assert!(a10(bound - 1));
    assert!(!a10(bound));
    let a17 = |k, a, b, n| {
        let w = [word(k, 1), word(a, 4), word(b, 4), word(n, 8)];
        core_writer_action_values_admitted(17, &[&w[0], &w[1], &w[2], &w[3]])
    };
    assert!(a17(0, 0, 9, 1) && !a17(0, 0, 9, 0) && !a17(0, 1, 0, 1));
    assert!(a17(1, 0, 9, 0) && !a17(1, 1, 0, 1));
    assert!(a17(2, 9, 0, 0) && !a17(2, 0, 1, 1));
    assert!(a17(3, 9, 9, 1) && !a17(3, 0, 0, 0));
    assert!(!a17(4, 0, 0, 1));
}
