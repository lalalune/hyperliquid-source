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
    decode_tracker::<BugAlertAcks>(path, bytes, |text| {
        foundation_ack_document(StrRead::new(text)).map(BugAlertAcks)
    })
    .map(|batch| batch.0)
}

/// Sequence fields follow the two reads at #115 0x14ab2f3 and 0x14ab32b.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Ignore {
    pub until: Timestamp,
    pub required_matches: Vec<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct CritMsgIgnores(Vec<Ignore>);

/// The normal tracker path ends in crit_msg_ignore.json. The specialized
/// reader at 0x15039e0 also accepts an expanded path ending in .rmp.
pub fn decode_ignore_file(path: &Path, bytes: &[u8]) -> Result<Vec<Ignore>, DecodeError> {
    decode_tracker::<CritMsgIgnores>(path, bytes, |text| serde_json::from_str(text))
        .map(|batch| batch.0)
}

fn decode_tracker<T: serde::de::DeserializeOwned>(
    path: &Path,
    bytes: &[u8],
    json: impl FnOnce(&str) -> serde_json::Result<T>,
) -> Result<T, DecodeError> {
    if path
        .extension()
        .is_some_and(|ext| foundation_extension_eq(ext.as_encoded_bytes(), b"rmp"))
    {
        let mut reader = rmp_serde::Deserializer::from_read_ref(bytes);
        reader.set_max_depth(32);
        T::deserialize(&mut reader).map_err(DecodeError::Binary)
    } else {
        let text = std::str::from_utf8(bytes).map_err(DecodeError::Text)?;
        json(text).map_err(DecodeError::Json)
    }
}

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

/// Decoded state after the polling interval gate at #115 0x1549adf.
/// The caller supplies the metadata result and already-read file bytes.
#[derive(Debug)]
pub struct IgnoreTracker {
    pub rules: CritMsgIgnores,
    pub modified: Timestamp,
    pub error: Option<DecodeError>,
}

impl From<Vec<Ignore>> for CritMsgIgnores {
    fn from(rules: Vec<Ignore>) -> Self {
        Self(rules)
    }
}

impl IgnoreTracker {
    /// Missing metadata leaves even a previous decode failure intact.
    /// Only a successful decode advances the saved modification time.
    pub fn refresh(&mut self, modified: Option<Timestamp>, path: &Path, bytes: &[u8]) -> bool {
        let Some(stamp) = modified else {
            return false;
        };
        if key(&stamp) <= key(&self.modified) {
            return false;
        }
        match decode_ignore_file(path, bytes) {
            Ok(rules) => {
                self.rules = rules.into();
                self.modified = stamp;
                self.error = None;
                true
            }
            Err(error) => {
                self.error = Some(error);
                false
            }
        }
    }
}

impl CritMsgIgnores {
    /// Compare against the entire formatted buffer at 0x1507f10.
    pub fn matches(&self, now: &Timestamp, text: &str) -> bool {
        let sample = key(now);
        self.0.iter().any(|rule| {
            sample < key(&rule.until)
                && rule.required_matches.iter().all(|part| text.contains(part))
        })
    }
}
