// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::{L1Map, NoVoter};
use serde::de::{MapAccess, SeqAccess, Visitor};
use std::fmt;
pub struct Rows;
type Empty = L1Map<NoVoter, ()>;
impl<'de> Visitor<'de> for Rows {
    type Value = Empty;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map or a sequence of tuples")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Empty, A::Error> {
        if let Some((k, _)) = a.next_entry::<NoVoter, ()>()? {
            match k {}
        }
        Ok(Empty::default())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Empty, A::Error> {
        if let Some((k, _)) = a.next_element::<(NoVoter, ())>()? {
            match k {}
        }
        Ok(Empty::default())
    }
}
#[cfg(not(control))]
#[inline(never)]
pub fn probe(input: &[u8]) -> Result<Empty, rmp_serde::decode::Error> {
    use serde::Deserializer;
    let mut d = rmp_serde::Deserializer::from_read_ref(input);
    (&mut d).deserialize_seq(Rows)
}
