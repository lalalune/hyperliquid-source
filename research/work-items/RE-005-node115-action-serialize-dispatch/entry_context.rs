
// RE-005 entry-context build (MIT). build.sh appends this file to action_serialize.rs and
// compiles the result with -Ccodegen-units=5. It gives SerializeMap::serialize_entry::<str, str>
// a second caller and rmp::encode::write_str::<Vec<u8>> a caller outside it, as node #115 has
// (47 and hundreds of direct callers). It is not part of the Action dispatcher claim.

/// Second caller of SerializeMap::serialize_entry::<str, str> on the named rmp-serde map.
pub struct DirectEntry;
impl serde::Serialize for DirectEntry {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("type", "direct")?;
        map.end()
    }
}
pub fn re005_direct_entry() -> usize {
    rmp_serde::to_vec_named(&std::hint::black_box(DirectEntry)).map(|v| v.len()).unwrap_or(0)
}
/// Caller of rmp::encode::write_str::<Vec<u8>> outside serialize_entry.
pub fn re005_direct_write_str(k: usize) -> usize {
    let mut v = Vec::new();
    let s = std::hint::black_box("direct");
    let _ = rmp::encode::write_str(&mut v, &s[..k.min(s.len())]);
    v.len()
}
#[used]
pub static RE005_ENTRY_CONTEXT: (fn() -> usize, fn(usize) -> usize) = (re005_direct_entry, re005_direct_write_str);
