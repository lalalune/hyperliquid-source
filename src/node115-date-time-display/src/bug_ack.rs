use crate::token_stamp::Timestamp;
use serde::Deserialize;
use serde_json::{Deserializer, Error, de::StrRead};

/// Field order is significant for sequence input. Map input may omit
/// neither field. The location outlives the reader's unescape buffer.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[repr(C)]
pub struct BugAlertAck {
    pub code_location: String,
    pub last_seen_before: Timestamp,
}

/// Consume one element, leaving the surrounding sequence delimiter unread.
#[unsafe(no_mangle)]
pub fn foundation_bug_ack(reader: &mut Deserializer<StrRead<'_>>) -> Result<BugAlertAck, Error> {
    BugAlertAck::deserialize(reader)
}
