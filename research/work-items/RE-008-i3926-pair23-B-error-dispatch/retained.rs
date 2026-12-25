#[no_mangle]
pub fn retain_fields() {
    use serde::ser::{SerializeMap, SerializeStructVariant};
    type J<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
    type Fields<'a> = <J<'a> as Serializer>::SerializeStructVariant;
    black_box(Fields::serialize_entry::<str, String> as *const ());
    black_box(Fields::serialize_entry::<str, Round> as *const ());
    black_box(Fields::serialize_entry::<str, Validator> as *const ());
    black_box(Fields::serialize_entry::<str, BlockHash> as *const ());
    black_box(Fields::serialize_entry::<str, ConsensusTxHash> as *const ());
    black_box(Fields::serialize_field::<String> as *const ());
    black_box(Fields::serialize_field::<Round> as *const ());
    black_box(Fields::serialize_field::<Validator> as *const ());
    black_box(Fields::serialize_field::<BlockHash> as *const ());
    black_box(Fields::serialize_field::<ConsensusTxHash> as *const ());
}
