use serde::ser::{SerializeStruct, SerializeTuple};
type Compound<'a, 'b> =
    serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;
struct SideNames(
    node115_alt_trading_action_serialize::types::Text,
    node115_alt_trading_action_serialize::types::Text,
);
impl Serialize for SideNames {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        let mut pair = writer.serialize_tuple(2)?;
        pair.serialize_element(&self.0)?;
        pair.serialize_element(&self.1)?;
        pair.end()
    }
}
#[inline(never)]
fn side_names(writer: &mut Compound<'_, '_>, names: &SideNames) -> serde_json::Result<()> {
    writer.serialize_field("sideNames", names)
}
