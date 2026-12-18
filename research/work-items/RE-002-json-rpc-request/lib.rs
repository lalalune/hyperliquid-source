use jsonrpsee_types::Request;
use serde::Deserialize;
use serde_json::de::{Deserializer, StrRead};
pub fn keep() {
    std::hint::black_box(serde_json::from_str::<serde_json::Value> as *const ());
    std::hint::black_box(serde_json::from_str::<Vec<String>> as *const ());
    std::hint::black_box(serde_json::from_str::<Vec<u64>> as *const ());
    std::hint::black_box(serde_json::from_str::<Request<'_>> as *const ());
    std::hint::black_box(Request::deserialize::<&mut Deserializer<StrRead<'_>>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Request<'_>> as *const ());
}
