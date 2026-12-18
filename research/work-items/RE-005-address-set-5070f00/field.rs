use std::collections::BTreeSet;
use node115_alt_trading_action_serialize::types::Address;
type Set = BTreeSet<Address>;
type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
#[inline(never)]
fn as_field(set: &Set, writer: &mut Writer<'_>) -> serde_json::Result<()> {
    serde::Serializer::collect_seq(writer, set)
}
