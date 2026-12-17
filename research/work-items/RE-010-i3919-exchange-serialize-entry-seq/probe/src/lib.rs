//! RE-010 probe (MIT) for node #115 0x5086890: serde_json PrettyFormatter SerializeMap::serialize_entry
//! of a str key and a Vec value whose Serialize impl calls Serializer::collect_seq out of line.
//! The element type is a stand-in: the entry body does not depend on it, and collect_seq is a relocation.
use serde::ser::SerializeMap;
type C<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
// The node calls serde_json serialize_key<str> out of line (0x510d230) and ignores its result:
// LLVM proved it infallible for Vec<u8> and dropped the return value. This wrapper stands in for
// that outlining decision of the much larger original crate.
#[inline(never)]
fn key(c: &mut C<'_>, k: &str) { let _ = c.serialize_key(k); }
#[unsafe(no_mangle)]
#[inline(never)]
pub fn zz_entry(c: &mut C<'_>, k: &str, v: &Vec<(u64, String)>) -> Result<(), serde_json::Error> { key(c, k); c.serialize_value(v) }
