use serde::{Serialize, Serializer};
use std::collections::BTreeSet;
pub struct Assets(BTreeSet<u32>);
impl Serialize for Assets {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(&self.0) }
}
/// Held as a wider word and written as a byte.
pub struct Leverage(u32);
impl Serialize for Leverage { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u8(self.0 as u8) } }
#[derive(Serialize)]
pub enum VoteGlobalAction {
    #[serde(rename = "a")] A_(String),
    #[serde(rename = "d")] D_(String),
    #[serde(rename = "l")] L_(BTreeSet<u32>),
    #[serde(rename = "x")] X_(BTreeSet<u32>),
    #[serde(rename = "jj")] Jj(Leverage),
    #[serde(rename = "k")] K(bool),
    #[serde(rename = "b")] B(u64),
}
