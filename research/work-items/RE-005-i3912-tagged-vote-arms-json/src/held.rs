//! Payloads whose serializers are compiled in another codegen unit than the one that writes the variants.
//! LLVM then learns only after its argument and result passes that they cannot fail, as in the node.
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;

#[derive(Serialize)]
pub struct Heading(pub String);
#[derive(Serialize)]
pub struct Assets(pub BTreeSet<u32>);
/// Loaded as four bytes, written as one. What it counts is unknown.
pub struct Wide(pub u32);
impl Serialize for Wide {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(self.0 as u8)
    }
}
