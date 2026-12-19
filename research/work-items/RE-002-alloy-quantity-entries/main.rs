use access_json::BoundedWriter;
use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Fields {
    #[serde(with = "alloy_serde::quantity::opt")]
    block_number: Option<u64>,
    #[serde(with = "alloy_serde::quantity::opt")]
    transaction_index: Option<u64>,
    #[serde(flatten)]
    rest: std::collections::BTreeMap<String, u64>,
}

#[derive(Serialize)]
struct History {
    #[serde(with = "alloy_serde::quantity::u128_vec_vec_opt")]
    reward: Option<Vec<Vec<u128>>>,
    #[serde(flatten)]
    rest: std::collections::BTreeMap<String, u64>,
}

fn main() {
    type S<'a> = &'a mut serde_json::Serializer<&'a mut BoundedWriter>;
    black_box(Fields::serialize::<S> as *const ());
    black_box(History::serialize::<S> as *const ());
}
