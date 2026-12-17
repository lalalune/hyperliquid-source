use crate::token_stamp::Timestamp;
use crate::{ack_document::foundation_ack_document, bug_ack::BugAlertAck};
use serde::Deserialize;
use serde_json::de::StrRead;
use std::path::Path;

/// Errors before the loader adds path context.
#[derive(Debug)]
pub enum DecodeError {
    Text(std::str::Utf8Error),
    Json(serde_json::Error),
    Binary(rmp_serde::decode::Error),
}

#[derive(Deserialize)]
struct BugAlertAcks(Vec<BugAlertAck>);

#[inline(never)]
#[unsafe(no_mangle)]
pub fn foundation_extension_eq(extension: &[u8], format: &[u8]) -> bool {
    extension.eq_ignore_ascii_case(format)
}

/// Decode already-read tracker bytes using the expanded Linux path.
/// Binary files contain one MessagePack value, without a JSON end check.
pub fn decode_ack_file(path: &Path, bytes: &[u8]) -> Result<Vec<BugAlertAck>, DecodeError> {
    if path
        .extension()
        .is_some_and(|ext| foundation_extension_eq(ext.as_encoded_bytes(), b"rmp"))
    {
        let mut reader = rmp_serde::Deserializer::from_read_ref(bytes);
        reader.set_max_depth(32);
        BugAlertAcks::deserialize(&mut reader)
            .map(|batch| batch.0)
            .map_err(DecodeError::Binary)
    } else {
        let text = std::str::from_utf8(bytes).map_err(DecodeError::Text)?;
        foundation_ack_document(StrRead::new(text)).map_err(DecodeError::Json)
    }
}

/// Critical-message tracker text records (#115 0x151b008). Sequence order
/// follows the two parser calls, independently of the in-memory field order.
#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Ignore {
    until: Timestamp,
    required_matches: Vec<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct CritMsgIgnores(Vec<Ignore>);

impl CritMsgIgnores {
    /// Compare against the entire formatted buffer at 0x1507f10.
    pub fn matches(&self, now: &Timestamp, text: &str) -> bool {
        // The packed date is signed. Seconds and subseconds are unsigned.
        fn key(stamp: &Timestamp) -> (i32, u32, u32) {
            let &[date, seconds, nanos] = stamp.0.as_chunks::<4>().0 else {
                unreachable!()
            };
            (
                i32::from_le_bytes(date),
                u32::from_le_bytes(seconds),
                u32::from_le_bytes(nanos),
            )
        }

        let sample = key(now);
        self.0.iter().any(|rule| {
            sample < key(&rule.until)
                && rule.required_matches.iter().all(|part| text.contains(part))
        })
    }
}
