#![forbid(unsafe_code)]
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(tag = "type")]
enum Tagged {
    First,
    Second,
}

fn main() {
    let data = std::hint::black_box(b"{}");
    let mut reader = serde_json::Deserializer::from_slice(data);
    let _ = std::hint::black_box(serde_path_to_error::deserialize::<_, Tagged>(&mut reader));
}
