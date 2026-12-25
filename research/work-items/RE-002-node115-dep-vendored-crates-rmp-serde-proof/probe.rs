use serde::{Serialize, Serializer, ser::SerializeMap};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTier {
    lower_bound: u64,
    max_leverage: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable {
    description: String,
    margin_tiers: Vec<RawMarginTier>,
}

type Map<'a> = <&'a mut rmp_serde::Serializer<Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>> as Serializer>::SerializeMap;

#[no_mangle]
pub fn entry(map: &mut Map<'_>, key: &str, value: &RawMarginTable) -> Result<(), rmp_serde::encode::Error> {
    map.serialize_entry(key, value)
}
fn main() {
    std::hint::black_box(entry as *const ());
    std::hint::black_box(rmp::encode::write_str::<Vec<u8>> as *const ());
}
