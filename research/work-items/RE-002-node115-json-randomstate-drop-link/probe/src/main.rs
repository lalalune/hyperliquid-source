#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde_json::{json, Map, Value};
use std::hint::black_box;
#[inline(never)]
fn nested(s: &str) {
    let _ = black_box(serde_json::from_str::<Value>(s));
    let _ = black_box(serde_json::from_str::<Map<String,Value>>(s));
    let _ = black_box(serde_json::from_slice::<Value>(s.as_bytes()));
    let _ = black_box(serde_json::from_reader::<_, Value>(s.as_bytes()));
    let mut value = json!({ "a": [1,2], "b": {"c":"ok"}, "d": s });
    value["d"]["key"] = Value::Null;
    let _ = black_box(serde_json::from_value::<Value>(value.clone()));
    let _ = black_box(serde_json::to_value(&value));
    let _ = black_box(serde_json::to_string_pretty(&value));
    let _ = black_box(serde_json::to_writer(Vec::new(), &value));
    let _ = black_box(serde_json::value::to_raw_value(&value));
    let _ = black_box(serde_json::Deserializer::from_str(s).into_iter::<Value>().collect::<Vec<_>>());
}
#[inline(never)]
fn ordered(input: Value) {
    let mut map = Map::new();
    map.insert(String::from("first"), input);
    map.insert(String::from("second"), json!(false));
    map.sort_keys();
    let _ = black_box(serde_json::to_value(map.clone()));
    let _ = black_box(serde_json::from_value::<Map<String,Value>>(Value::Object(map)));
}
fn main() {
    nested(black_box(r#"{"x":"y"}"#));
    ordered(black_box(json!({"z": 0})));
}
