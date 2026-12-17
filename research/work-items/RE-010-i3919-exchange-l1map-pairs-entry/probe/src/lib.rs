//! RE-010 probe (MIT) for node #115 0x507af50: serde_json PrettyFormatter SerializeMap::serialize_entry
//! of a str key and an L1Map<H160, (u64, Kind)> written as a sequence of [key, value] pairs.
//! l1_map.rs is a copy of src/node115-base/src/l1_map.rs (foundation lane) with one #[inline] on iter().
use serde::ser::{Serialize, SerializeMap, Serializer};
use primitive_types::H160;

#[allow(dead_code)]
pub mod l1_map;
use l1_map::L1Map;

#[derive(serde::Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind { Technical, Treasury }

pub struct Pairs(pub L1Map<H160, (u64, Kind)>);
impl Serialize for Pairs {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.0.iter().map(|(k, v)| (k, v))) }
}
type C<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
// The node calls serde_json serialize_key<str> out of line (0x510d230) and ignores its result:
// LLVM proved it infallible for Vec<u8> and dropped the return value. This wrapper stands in for
// that outlining decision of the much larger original crate.
#[inline(never)]
fn key(c: &mut C<'_>, k: &str) { let _ = c.serialize_key(k); }
#[unsafe(no_mangle)]
#[inline(never)]
pub fn zz_entry(c: &mut C<'_>, k: &str, v: &Pairs) -> Result<(), serde_json::Error> { key(c, k); c.serialize_value(v) }
