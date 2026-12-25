//! What serde derives for `enum UsdcRouting`: the visitor names the type in every message about an unexpected value.
use serde::de::{value::Error, Deserialize, IntoDeserializer};
use std::hint::black_box;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub enum UsdcRouting {
    Normal,
    PreferCctp { min_balance: u64 },
}

fn main() {
    // A number is no variant name; the default visit_u64 reports it with the visitor's `expecting`.
    let read = UsdcRouting::deserialize(serde::de::value::BoolDeserializer::<Error>::new(black_box(true)));
    if let Err(error) = read {
        println!("{error}");
    }
    let number: serde::de::value::U64Deserializer<Error> = black_box(1u64).into_deserializer();
    println!("{}", UsdcRouting::deserialize(number).is_err());
}
