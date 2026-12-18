struct Args {
    quote_token: Index,
    name_and_description: (Text, Text),
    side_names: SideNames,
}
struct Keywords(L1Map<Text, Text>);
impl Serialize for Keywords {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        writer.collect_seq(self.0.iter())
    }
}
struct Price {
    id: Text,
    keyword_to_value: Keywords,
    deployer_fee_scale: Text,
}
#[inline(never)]
fn arguments<'a>(
    value: &Args,
    serializer: &mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
) -> serde_json::Result<()> {
    let mut fields = serde::Serializer::serialize_struct(serializer, "OutcomeArgs", 3)?;
    SerializeStruct::serialize_field(&mut fields, "quoteToken", &value.quote_token)?;
    SerializeStruct::serialize_field(
        &mut fields,
        "nameAndDescription",
        &value.name_and_description,
    )?;
    SerializeStruct::serialize_field(&mut fields, "sideNames", &value.side_names)?;
    fields.finish_fields()
}
#[inline(never)]
fn priced<'a>(
    value: &Price,
    serializer: &mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
) -> serde_json::Result<()> {
    let mut fields = serde::Serializer::serialize_struct(serializer, "PricedTemplateInstance", 3)?;
    SerializeStruct::serialize_field(&mut fields, "id", &value.id)?;
    SerializeStruct::serialize_field(&mut fields, "keywordToValue", &value.keyword_to_value)?;
    SerializeStruct::serialize_field(&mut fields, "deployerFeeScale", &value.deployer_fee_scale)?;
    fields.finish_fields()
}
