use serde_json::{value::RawValue, Value};
use std::hint::black_box;

fn inspect(data: &[u8]) -> serde_json::Result<String> {
    let v: Value = serde_json::from_slice(data)?;
    let raw: &RawValue = serde_json::from_slice(data)?;
    let mut buffer = Vec::new();
    serde_json::to_writer(&mut buffer, &v)?;
    let _: Value = serde_json::from_reader(buffer.as_slice())?;
    serde_json::to_string_pretty(&(v, raw))
}

fn main() {
    let input = std::env::args().nth(1).unwrap_or_default();
    println!("{:?}", inspect(black_box(input.as_bytes())));
}

#[test]
fn exercises_slice_reader() {
    assert!(inspect(br#"{"a":[1,2.75,"x\n"]}"#).unwrap().contains("2.75"));
    assert!(inspect(br#"{"a":[1,}"#).is_err());
    assert!(inspect(&[b'"', 255, b'"']).is_err());
}
