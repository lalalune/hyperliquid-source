use indexmap::IndexMap;
use serde::{Deserialize, Deserializer};

pub struct Sequence(pub IndexMap<u64, u64>);

impl<'de> Deserialize<'de> for Sequence {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        indexmap::map::serde_seq::deserialize(input).map(Self)
    }
}

#[inline(never)]
pub fn read(input: &str) -> serde_json::Result<Sequence> {
    serde_json::from_str(input)
}
