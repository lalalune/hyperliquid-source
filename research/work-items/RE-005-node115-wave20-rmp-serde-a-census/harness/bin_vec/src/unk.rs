//! Unknown-length sequence wrapper (forces the `Serializer<Vec<u8>, DefaultConfig>`
//! element instantiation used inside rmp-serde's unknown-length compound).
use serde::{Serialize, Serializer};

pub struct UnknownLen<'a, T>(pub &'a [T]);
impl<'a, T: Serialize> Serialize for UnknownLen<'a, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(None)?;
        for x in self.0 {
            seq.serialize_element(x)?;
        }
        seq.end()
    }
}
