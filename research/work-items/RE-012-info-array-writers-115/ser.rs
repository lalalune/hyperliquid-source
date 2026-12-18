// SPDX-License-Identifier: MIT
//! Partial projections only. Opaque bytes and omitted fields carry no semantics here.
use serde::{ser::SerializeStruct, Serialize, Serializer};
#[repr(C)]
pub struct FrontendOrder {
    coin: String,
    trigger_condition: String,
    children: Vec<Self>,
    order_type: String,
    rest: [u64; 9],
}
impl Serialize for FrontendOrder {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut fields = s.serialize_struct("FrontendOrder", 4)?;
        fields.serialize_field("coin", &self.coin)?;
        fields.serialize_field("triggerCondition", &self.trigger_condition)?;
        fields.serialize_field("children", &self.children)?;
        fields.serialize_field("orderType", &self.order_type)?;
        fields.end()
    }
}
#[repr(C)]
pub struct SubAccount {
    spot: [u64; 21],
    name: String,
    remaining: [u64; 19],
}
impl Serialize for SubAccount {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut fields = s.serialize_struct("SubAccount", 1)?;
        fields.serialize_field("name", &self.name)?;
        fields.end()
    }
}
#[no_mangle]
pub fn frontend(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    rows: &Vec<FrontendOrder>,
) -> serde_json::Result<()> {
    s.collect_seq(rows)
}
#[no_mangle]
pub fn accounts(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    rows: &Vec<SubAccount>,
) -> serde_json::Result<()> {
    s.collect_seq(rows)
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<FrontendOrder>() == 168 && offset_of!(FrontendOrder, children) == 48);
    assert!(size_of::<SubAccount>() == 344 && offset_of!(SubAccount, name) == 168);
};
