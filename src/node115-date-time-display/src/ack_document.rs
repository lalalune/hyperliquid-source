use crate::{ack_batch::foundation_ack_batch, bug_ack::BugAlertAck};
use serde_json::{Deserializer, Error, de::StrRead};

/// Decode a complete acknowledgement document. Only JSON whitespace
/// may follow the array. Keep the record error if decoding failed.
#[unsafe(no_mangle)]
pub fn foundation_ack_document(input: StrRead<'_>) -> Result<Vec<BugAlertAck>, Error> {
    let mut reader = Deserializer::new(input);
    let batch = match foundation_ack_batch(&mut reader) {
        Ok(records) => records,
        Err(error) => return Err(error),
    };
    match reader.end() {
        Ok(()) => Ok(batch),
        Err(error) => Err(error),
    }
}
