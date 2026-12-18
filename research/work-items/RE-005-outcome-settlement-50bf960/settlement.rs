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
use node115_alt_trading_action_serialize::types::{Index, Text};
struct Settlement {
    outcome: Index,
    settle_fraction: Text,
    details: Text,
    name_and_description: (Text, Text),
    side_names: SideNames,
}

#[inline(never)]
fn settlement<'a>(
    value: &Settlement,
    serializer: &mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
) -> serde_json::Result<()> {
    let mut fields = serde::Serializer::serialize_struct(serializer, "OutcomeSettlement", 5)?;
    fields.serialize_field("outcome", &value.outcome)?;
    fields.serialize_field("settleFraction", &value.settle_fraction)?;
    fields.serialize_field("details", &value.details)?;
    fields.serialize_field("nameAndDescription", &value.name_and_description)?;
    side_names(&mut fields, &value.side_names)?;
    SerializeStruct::end(fields)
}
