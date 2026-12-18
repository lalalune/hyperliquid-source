use serde::ser::{SerializeStruct, SerializeTuple};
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
use node115_alt_trading_action_serialize::{
    outcome::HintKind,
    types::{L1Map, Text},
};
use serde::ser::SerializeStructVariant;
enum Role {
    StandaloneOutcome(SideNames),
    Question,
    QuestionOutcome(Text),
}
impl Serialize for Role {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        let n = "UnvalidatedTemplateRole";
        match self {
            Self::StandaloneOutcome(names) => {
                let mut fields = writer.serialize_struct_variant(n, 0, "standaloneOutcome", 1)?;
                fields.serialize_field("sideNames", names)?;
                fields.end()
            }
            Self::Question => writer.serialize_unit_variant(n, 1, "question"),
            Self::QuestionOutcome(parent) => {
                let mut fields = writer.serialize_struct_variant(n, 2, "questionOutcome", 1)?;
                fields.serialize_field("parent", parent)?;
                fields.end()
            }
        }
    }
}
struct Hints(L1Map<Text, HintKind>);
impl Serialize for Hints {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        writer.collect_seq(self.0.iter())
    }
}
struct Template {
    id: Text,
    role: Role,
    name_and_description: (Text, Text),
    keyword_to_hint: Hints,
}
#[inline(never)]
fn template<'a>(
    value: &Template,
    serializer: &mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
) -> serde_json::Result<()> {
    let mut fields = serde::Serializer::serialize_struct(serializer, "Template", 4)?;
    SerializeStruct::serialize_field(&mut fields, "id", &value.id)?;
    SerializeStruct::serialize_field(&mut fields, "role", &value.role)?;
    SerializeStruct::serialize_field(
        &mut fields,
        "nameAndDescription",
        &value.name_and_description,
    )?;
    SerializeStruct::serialize_field(&mut fields, "keywordToHint", &value.keyword_to_hint)?;
    SerializeStruct::end(fields)
}
fn variable<'a>(
    s: &mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
    n: usize,
) -> serde_json::Result<()> {
    let v = serde::Serializer::serialize_struct_variant(s, "Shape", 0, "fields", n)?;
    SerializeStructVariant::end(v)
}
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
    SerializeStruct::serialize_field(&mut fields, "outcome", &value.outcome)?;
    SerializeStruct::serialize_field(&mut fields, "settleFraction", &value.settle_fraction)?;
    SerializeStruct::serialize_field(&mut fields, "details", &value.details)?;
    SerializeStruct::serialize_field(
        &mut fields,
        "nameAndDescription",
        &value.name_and_description,
    )?;
    SerializeStruct::serialize_field(&mut fields, "sideNames", &value.side_names)?;
    SerializeStruct::end(fields)
}
use node115_alt_trading_action_serialize::types::Index;
