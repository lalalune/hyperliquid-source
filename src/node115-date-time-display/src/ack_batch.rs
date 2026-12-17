use crate::bug_ack::BugAlertAck;
use serde::de::{Deserializer, SeqAccess, Visitor};
use serde_json::{Error, de::StrRead};
use std::fmt;

struct AckBatch;

impl<'de> Visitor<'de> for AckBatch {
    type Value = Vec<BugAlertAck>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a sequence")
    }

    #[inline(never)]
    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
        let mut records = Vec::new();
        // Decode before growing. On either access or field failure the
        // prefix and its owned locations drop together.
        while let Some(record) = input.next_element()? {
            records.push(record);
        }
        Ok(records)
    }
}

/// Read one array and leave subsequent stream tokens to the caller.
#[unsafe(no_mangle)]
pub fn foundation_ack_batch(
    reader: &mut serde_json::Deserializer<StrRead<'_>>,
) -> Result<Vec<BugAlertAck>, Error> {
    reader.deserialize_seq(AckBatch)
}
