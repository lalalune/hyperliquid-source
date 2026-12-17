#[path = "../../../src/node115-date-time-display/src/ack_batch.rs"]
mod ack_batch;
#[path = "../../../src/node115-date-time-display/src/ack_codec.rs"]
mod ack_codec;
#[path = "../../../src/node115-date-time-display/src/ack_document.rs"]
mod ack_document;
#[path = "../../../src/node115-date-time-display/src/bug_ack.rs"]
mod bug_ack;
#[allow(unused_attributes)]
#[path = "../../../src/node115-date-time-display/src/token_stamp.rs"]
mod token_stamp;
use ack_codec::{DecodeError, IgnoreTracker};
use std::path::Path;
use token_stamp::Timestamp;

fn stamp(day: i32, sec: u32, ns: u32) -> Timestamp {
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(&day.to_le_bytes());
    bytes[4..8].copy_from_slice(&sec.to_le_bytes());
    bytes[8..].copy_from_slice(&ns.to_le_bytes());
    Timestamp(bytes)
}

fn main() {
    let path = Path::new("crit_msg_ignore.json");
    let mut tracker = IgnoreTracker {
        modified: stamp(-1, 5, 9),
        rules: Vec::new().into(),
        error: None,
    };
    let json = br#"[["2024-01-01T00:00:00",["alpha","beta"]]]"#;
    assert!(tracker.refresh(Some(stamp(1, 0, 0)), path, json));
    let now = stamp(1, 0, 0);
    assert!(tracker.rules.matches(&now, "beta alpha"));
    assert!(!tracker.rules.matches(&now, "alpha"));
    assert!(!tracker.refresh(Some(stamp(1, 0, 1)), path, &json[..json.len() - 1]));
    assert!(matches!(tracker.error, Some(DecodeError::Json(_))));
    for time in [None, Some(stamp(-1, 5, 9)), Some(stamp(1, 0, 0))] {
        assert!(!tracker.refresh(time, path, b"[]"));
        assert!(tracker.rules.matches(&now, "alpha beta"));
        assert_eq!(tracker.modified, now);
        assert!(matches!(tracker.error, Some(DecodeError::Json(_))));
    }
    assert!(tracker.refresh(Some(stamp(1, 0, 1)), path, b"[]"));
    assert_eq!(tracker.modified, stamp(1, 0, 1));
    assert!(!tracker.rules.matches(&now, "alpha beta"));
    assert!(tracker.error.is_none());
    println!(
        "JSON signed date crossing, truncation, missing/older/equal, +1ns retry and clear passed"
    );
    let binary = Path::new("ignore.RmP");
    assert!(!tracker.refresh(Some(stamp(1, 1, 0)), binary, &[0x91]));
    assert!(matches!(tracker.error, Some(DecodeError::Binary(_))));
    assert_eq!(tracker.modified, stamp(1, 0, 1));
    assert!(tracker.refresh(Some(stamp(1, 1, 0)), binary, &[0x90]));
    assert_eq!(tracker.modified, stamp(1, 1, 0));
    assert!(tracker.error.is_none());
    println!("MessagePack truncated array, seconds rollover retry and clear passed");
}
