// SPDX-License-Identifier: MIT
//! Partial projection of #115 perpDexs metadata.
use serde::{ser::SerializeStruct, Serialize, Serializer};
#[repr(C)]
pub struct PerpDex {
    name: String,
    full_name: String,
    rest: [u64; 28],
}
impl Serialize for PerpDex {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut fields = s.serialize_struct("PerpDex", 2)?;
        fields.serialize_field("name", &self.name)?;
        fields.serialize_field("fullName", &self.full_name)?;
        fields.end()
    }
}
#[no_mangle]
pub fn dexs(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    rows: &Vec<Option<PerpDex>>,
) -> serde_json::Result<()> {
    s.collect_seq(rows)
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Option<PerpDex>>() == 272 && offset_of!(PerpDex, full_name) == 24);
};
