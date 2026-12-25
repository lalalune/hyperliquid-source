#![forbid(unsafe_code)]
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct CollectDisp<'a>(&'a str, u64);
impl<'a> Serialize for CollectDisp<'a> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("{}:{}", self.0, self.1))
    }
}

#[inline(never)]
pub fn reserve_other(v2: &mut Vec<u64>, v3: &mut Vec<[u8; 24]>) {
    v2.reserve(black_box(1));
    v3.reserve(black_box(1));
}

#[inline(never)]
pub fn w_nums(
    b: &mut Vec<u8>,
    si: &[i64],
    di: &VecDeque<i64>,
    bi: &BTreeSet<i64>,
    mi: &BTreeMap<String, i64>,
    su: &[u64],
    du: &VecDeque<u64>,
    bu: &BTreeSet<u64>,
    mu: &BTreeMap<String, u64>,
) -> serde_json::Result<()> {
    serde_json::to_writer(&mut *b, si)?;
    serde_json::to_writer(&mut *b, di)?;
    serde_json::to_writer(&mut *b, bi)?;
    serde_json::to_writer(&mut *b, mi)?;
    serde_json::to_writer(&mut *b, su)?;
    serde_json::to_writer(&mut *b, du)?;
    serde_json::to_writer(&mut *b, bu)?;
    serde_json::to_writer(&mut *b, mu)
}

#[inline(never)]
pub fn cs0(b: &mut Vec<u8>, a: &str, n: u64) -> serde_json::Result<()> {
    serde_json::to_writer(b, &CollectDisp(a, n))
}

#[inline(never)]
pub fn cs1(b: &mut Vec<u8>, a: &str, n: u64) -> serde_json::Result<()> {
    serde_json::to_writer(b, &CollectDisp(a, n))
}

#[inline(never)]
pub fn cs2(b: &mut Vec<u8>, a: &str, n: u64) -> serde_json::Result<()> {
    serde_json::to_writer(b, &CollectDisp(a, n))
}

#[inline(never)]
pub fn w_val(b: &mut Vec<u8>, v: &Value) -> serde_json::Result<()> {
    serde_json::to_writer(b, v)
}

#[inline(never)]
pub fn w_slice(b: &mut Vec<u8>, v: &[Value]) -> serde_json::Result<()> {
    serde_json::to_writer(b, v)
}

#[inline(never)]
pub fn w_map(b: &mut Vec<u8>, m: &Map<String, Value>) -> serde_json::Result<()> {
    serde_json::to_writer(b, m)
}

fn main() {
    let mut v2 = Vec::new();
    let mut v3 = Vec::new();
    reserve_other(&mut v2, &mut v3);
    let mut buf = Vec::new();
    let di = VecDeque::from([-1i64, -2]);
    let bi = BTreeSet::from([-1i64, -2]);
    let mi = BTreeMap::from([("a".to_string(), -1i64)]);
    let du = VecDeque::from([1u64, 2]);
    let bu = BTreeSet::from([1u64, 2]);
    let mu = BTreeMap::from([("a".to_string(), 1u64)]);
    let _ = black_box(w_nums(
        &mut buf,
        black_box(&[-1i64, -2]),
        black_box(&di),
        black_box(&bi),
        black_box(&mi),
        black_box(&[1u64, 2]),
        black_box(&du),
        black_box(&bu),
        black_box(&mu),
    ));
    let _ = black_box(cs0(&mut buf, black_box("a"), black_box(1)));
    let _ = black_box(cs1(&mut buf, black_box("b"), black_box(2)));
    let _ = black_box(cs2(&mut buf, black_box("c"), black_box(3)));
    let value = black_box(Value::Null);
    let _ = black_box(w_val(&mut buf, &value));
    let sl = black_box(vec![value.clone(), value.clone()]);
    let _ = black_box(w_slice(&mut buf, &sl));
    let mut mp = Map::new();
    mp.insert("k".to_string(), value);
    let _ = black_box(w_map(&mut buf, black_box(&mp)));
    black_box((&v2, &v3, &buf));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn value_serialize_roundtrip_all_variants() {
        let mut obj = Map::new();
        obj.insert("n".to_string(), Value::Null);
        obj.insert("t".to_string(), Value::Bool(true));
        obj.insert("f".to_string(), Value::Bool(false));
        obj.insert("i".to_string(), json!(-42i64));
        obj.insert("u".to_string(), json!(u64::MAX));
        obj.insert("d".to_string(), json!(1.5));
        obj.insert("s".to_string(), json!("a\"b\nc"));
        obj.insert("a".to_string(), json!([1, "x", null]));
        let v = Value::Object(obj);
        let mut buf = Vec::new();
        w_val(&mut buf, &v).unwrap();
        let parsed: Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(parsed, v);
    }

    #[test]
    fn collect_disp_and_numeric_collections() {
        let mut buf = Vec::new();
        cs0(&mut buf, "k", 7).unwrap();
        assert_eq!(buf, b"\"k:7\"");
        buf.clear();
        w_nums(
            &mut buf,
            &[-3],
            &VecDeque::from([-1]),
            &BTreeSet::from([-2]),
            &BTreeMap::from([("x".to_string(), -4)]),
            &[3],
            &VecDeque::from([1]),
            &BTreeSet::from([2]),
            &BTreeMap::from([("y".to_string(), 4)]),
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(&buf).unwrap(),
            "[-3][-1][-2]{\"x\":-4}[3][1][2]{\"y\":4}"
        );
    }
}
