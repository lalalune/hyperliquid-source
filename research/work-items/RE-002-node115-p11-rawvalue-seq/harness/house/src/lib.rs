// MIT. A separate crate that pushes onto Vec<&RawValue>: its RawVec grow_one instance is then
// external to the reader crate and is called through the GOT, as in node 115.
use serde_json::value::RawValue;
pub fn append<'a>(v: &mut Vec<&'a RawValue>, x: &'a RawValue) {
    v.push(x)
}
