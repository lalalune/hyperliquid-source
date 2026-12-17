#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

include!("variants.rs");

#[derive(serde::Deserialize)]
#[serde(tag = "k")]
enum Wrapper {
    A { v: AwsName },
}

fn main() {
    let s = black_box("");
    let b = s.as_bytes();
    let _ = black_box(rmp_serde::from_slice::<AwsName>(b));
    let _ = black_box(serde_json::from_str::<AwsName>(s));
    let _ = black_box(serde_json::from_slice::<AwsName>(b));
    let _ = black_box(serde_json::from_value::<AwsName>(black_box(serde_json::Value::Null)));
    let _ = black_box(serde_json::from_slice::<Wrapper>(b));
    let _ = black_box(rmp_serde::from_slice::<Wrapper>(b));
    let mut jd = serde_json::Deserializer::from_slice(b);
    let _ = black_box(serde_path_to_error::deserialize::<_, AwsName>(&mut jd));
}
