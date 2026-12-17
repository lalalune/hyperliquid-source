#![allow(dead_code)]
#[path = "../../../../src/node115-date-time-display/src/ack_batch.rs"]
mod ack_batch;
#[path = "../../../../src/node115-date-time-display/src/ack_codec.rs"]
mod ack_codec;
#[path = "../../../../src/node115-date-time-display/src/ack_document.rs"]
mod ack_document;
#[path = "../../../../src/node115-date-time-display/src/bug_ack.rs"]
mod bug_ack;
#[allow(unused_attributes)]
#[path = "../../../../src/node115-date-time-display/src/token_stamp.rs"]
mod token_stamp;

use ack_codec::CritMsgIgnores;
use node115_base::{runtime_utils::TrackedFile, time::from_unix_millis};
use std::{
    fs::File,
    time::{Duration, UNIX_EPOCH},
};
use token_stamp::Timestamp;

fn parse(input: &str) -> serde_json::Result<CritMsgIgnores> {
    serde_json::from_str(input)
}

fn stamp(text: &str) -> Timestamp {
    Timestamp(fixed_items::parse(text).unwrap())
}

fn main() {
    let now = stamp("2024-02-29T00:00:00");
    let map = r#"[{"required_matches":["b","a","a",""],"extra":[{}],"unt\u0069l":"2024-02-29T00:00:00.000000001"}]"#;
    let seq = r#"[["2024-02-29T00:00:00.000000001",["b","a","a",""]]]"#;
    let rules = parse(map).unwrap();
    assert_eq!(rules, parse(seq).unwrap());
    assert!(rules.matches(&now, "ab"));
    assert!(!rules.matches(&now, "aB"));
    assert!(!rules.matches(&stamp("2024-02-29T00:00:00.000000001"), "ab"));
    assert!(!rules.matches(&stamp("2024-02-29T00:00:01"), "ab"));
    assert!(!parse("[]").unwrap().matches(&now, ""));
    assert!(
        !parse(r#"[["2024-02-28T00:00:00",[]]]"#)
            .unwrap()
            .matches(&now, "")
    );
    let any = parse(r#"[["2024-02-28T00:00:00",[]],["2024-03-01T00:00:00",[]]]"#).unwrap();
    assert!(any.matches(&now, ""));
    let early = parse(r#"[["0001-01-01T00:00:00",["é"]]]"#).unwrap();
    assert!(early.matches(&stamp("-0001-12-31T23:59:59"), "é"));
    println!(
        "map = sequence, escaped key, unknown value, strict cutoff, signed year, case, reuse, empty and disjunction OK"
    );

    for (input, reason) in [
        (r#"[{}]"#, "missing field `until`"),
        (
            r#"[{"until":"2024-01-01T00:00:00","required_Matches":[]}]"#,
            "missing field `required_matches`",
        ),
        (
            r#"[{"until":"2024-01-01T00:00:00","until"!}]"#,
            "duplicate field `until`",
        ),
        (
            r#"[{"required_matches":[],"required_matches"!}]"#,
            "duplicate field `required_matches`",
        ),
        (r#"[["2024-01-01T00:00:00",[],0]]"#, "trailing characters"),
        (r#"[["2024-01-01T00:00:00"]]"#, "invalid length 1"),
        (r#"[["2024-01-01T00:00:00",[1]]]"#, "expected a string"),
        (r#"[["2024-02-30T00:00:00",[]]]"#, "input is out of range"),
        (r#"[[0,[]]]"#, "invalid type"),
        (r#"[{"other":!}]"#, "expected value"),
    ] {
        let error = parse(input).unwrap_err().to_string();
        println!("{input} => {error}");
        assert!(error.contains(reason));
    }
    for byte in 0..=127 {
        let input = format!("{seq} {}", char::from(byte));
        assert_eq!(parse(&input).is_ok(), matches!(byte, 9 | 10 | 13 | 32));
    }
    for n in 0..seq.len() {
        assert!(parse(&seq[..n]).is_err());
    }
    println!("128 ASCII tails, {} truncations OK", seq.len());

    let path = std::env::args().nth(1).unwrap();
    let file = File::create_new(&path).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(20))
        .unwrap();
    let mut tracker = TrackedFile::new(path.clone(), rules, 5.0).unwrap();
    let tick = |ms| from_unix_millis(ms).unwrap();
    let bad = r#"[["2024-03-01T00:00:00",[]],{}]"#;
    let mut reports = 0;
    assert!(!tracker.reload_if_changed(&tick(0), |_| Ok(parse(bad)?), |_| reports += 1));
    assert_eq!(reports, 1);
    assert!(tracker.last_error().is_some());
    let old = tracker.value(|_| {});
    assert!(old.matches(&now, "ab"));
    assert!(!old.matches(&now, ""));
    assert!(!tracker.reload_if_changed(&tick(5000), |_| unreachable!(), |_| unreachable!()));
    assert!(tracker.reload_if_changed(&tick(5001), |_| Ok(parse("[]")?), |_| unreachable!()));
    assert!(tracker.last_error().is_none());
    assert!(!tracker.value(|_| unreachable!()).matches(&now, "ab"));
    std::fs::remove_file(path).unwrap();
    println!(
        "bad second record retained old matches, same stamp blocked at 5s, replaced at 5.001s OK"
    );
}
