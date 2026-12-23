use serde::ser::{Serialize, SerializeSeq, Serializer};
/// A sequence whose length is not announced, as with a filtered iterator.
pub struct Unsized(pub Vec<u64>);
impl Serialize for Unsized {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut q = s.serialize_seq(None)?;
        for x in &self.0 { q.serialize_element(x)?; }
        q.end()
    }
}
