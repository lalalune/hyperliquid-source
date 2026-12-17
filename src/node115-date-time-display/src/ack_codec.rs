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
