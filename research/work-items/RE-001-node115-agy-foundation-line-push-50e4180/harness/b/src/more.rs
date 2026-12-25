//! Other instances of two library modules, so that each keeps a unit of its own. They only decide the grouping.
#[inline(never)]
pub fn vectors(a: &mut Vec<[u64; 3]>, b: &mut Vec<[u32; 9]>, c: &mut Vec<String>, x: &[[u64; 3]], y: &[String]) {
    a.insert(1, [7; 3]); a.extend_from_slice(x); a.retain(|v| v[0] > 3); a.dedup(); a.splice(1..2, x.iter().map(|v| [v[1]; 3]));
    b.insert(2, [5; 9]); b.dedup_by_key(|v| v[2]); b.retain(|v| v[1] > 4); b.extend(x.iter().map(|v| [v[0] as u32; 9])); b.resize(40, [0; 9]);
    c.insert(3, String::new()); c.extend_from_slice(y); c.retain(|v| v.len() > 2); c.dedup(); c.splice(0..1, y.iter().cloned()); c.truncate(8);
    *a = a.iter().rev().copied().collect(); *b = b.iter().filter(|v| v[3] > 1).copied().collect(); *c = c.iter().filter(|v| !v.is_empty()).cloned().collect();
}
#[inline(never)]
pub fn hexes(a: &mut [u8], b: &[u8], f: &mut std::fmt::Formatter<'_>, t: &str) -> Vec<Option<serde_json::Value>> {
    use impl_serde::serialize::{ExpectedLen, deserialize, deserialize_check_len, serialize, serialize_raw, serialize_uint};
    use serde_json::{Deserializer, Value, value};
    let v = vec![serialize_raw(a, b, value::Serializer).ok(), serialize(b, value::Serializer).ok(), serialize_uint(a, b, value::Serializer).ok()];
    let _ = (serialize_raw(a, b, &mut *f), serialize(b, &mut *f), serialize_uint(a, b, &mut *f));
    let _ = (deserialize(&mut Deserializer::from_str(t)), deserialize(&mut Deserializer::from_slice(b)), deserialize(Value::Null), deserialize(&Value::Null));
    let _ = deserialize_check_len(&mut Deserializer::from_str(t), ExpectedLen::Exact(a));
    let _ = deserialize_check_len(&mut Deserializer::from_slice(b), ExpectedLen::Between(1, a));
    let _ = (deserialize_check_len(Value::Null, ExpectedLen::Between(1, a)), deserialize_check_len(&Value::Null, ExpectedLen::Exact(a)));
    v
}
pub fn keep() {
    std::hint::black_box(vectors as *const ());
    std::hint::black_box(hexes as *const ());
}
