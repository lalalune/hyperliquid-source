#![forbid(unsafe_code)]
use serde::{Serialize,Serializer};
pub struct TokenSpec {
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}
impl Serialize for TokenSpec {
    // Preserve the separately observed TokenSpec call boundary in this probe.
    #[inline(never)]
    fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields=s.serialize_struct("TokenSpec",3)?;
        fields.serialize_field("name",&self.name)?;
        fields.serialize_field("szDecimals",&self.sz_decimals)?;
        fields.serialize_field("weiDecimals",&self.wei_decimals)?;
        fields.end()
    }
}
