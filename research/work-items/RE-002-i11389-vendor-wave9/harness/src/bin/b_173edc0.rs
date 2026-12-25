#![forbid(unsafe_code)]
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn reserve_other(v2: &mut Vec<u64>, v3: &mut Vec<[u8; 24]>) {
    v2.reserve(black_box(1));
    v3.reserve(black_box(1));
}

#[inline(never)]
pub fn w_u64_pretty(
    b: &mut Vec<u8>,
    su: &[u64],
    du: &VecDeque<u64>,
    bu: &BTreeSet<u64>,
    mu: &BTreeMap<String, u64>,
) -> serde_json::Result<()> {
    serde_json::to_writer_pretty(&mut *b, su)?;
    serde_json::to_writer_pretty(&mut *b, du)?;
    serde_json::to_writer_pretty(&mut *b, bu)?;
    serde_json::to_writer_pretty(&mut *b, mu)
}

#[inline(never)]
pub fn w_strs(
    b: &mut Vec<u8>,
    ss: &[String],
    ds: &VecDeque<String>,
    bs: &BTreeSet<String>,
    ms: &BTreeMap<String, String>,
) -> serde_json::Result<()> {
    serde_json::to_writer(&mut *b, ss)?;
    serde_json::to_writer(&mut *b, ds)?;
    serde_json::to_writer(&mut *b, bs)?;
    serde_json::to_writer(&mut *b, ms)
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

pub mod ext {
    use serde_json::Value;
    #[inline(never)]
    pub fn w_val_ext(b: &mut Vec<u8>, v: &Value) -> serde_json::Result<()> {
        serde_json::to_writer(b, v)
    }
    #[inline(never)]
    pub fn w_slice_ext(b: &mut Vec<u8>, v: &[Value]) -> serde_json::Result<()> {
        serde_json::to_writer(b, v)
    }
}

pub mod ext2 {
    use serde::Serialize;
    use serde_json::Value;
    use std::hint::black_box;
    #[inline(never)]
    pub fn keep_val_fn<S: serde::Serializer>(v: &Value, s: S) -> Result<S::Ok, S::Error> {
        let f: fn(&Value, S) -> Result<S::Ok, S::Error> = <Value as Serialize>::serialize;
        black_box(f)(v, s)
    }
}

fn main() {
    let mut v2 = Vec::new();
    let mut v3 = Vec::new();
    reserve_other(&mut v2, &mut v3);
    let mut buf = Vec::new();
    let du = VecDeque::from([1u64, 2]);
    let bu = BTreeSet::from([1u64, 2]);
    let mu = BTreeMap::from([("a".to_string(), 1u64)]);
    let _ = black_box(w_u64_pretty(
        &mut buf,
        black_box(&[1u64, 2]),
        black_box(&du),
        black_box(&bu),
        black_box(&mu),
    ));
    let ss = vec!["a".to_string(), "b".to_string()];
    let ds = VecDeque::from(["a".to_string()]);
    let bs = BTreeSet::from(["a".to_string()]);
    let ms = BTreeMap::from([("a".to_string(), "b".to_string())]);
    let _ = black_box(w_strs(
        &mut buf,
        black_box(&ss),
        black_box(&ds),
        black_box(&bs),
        black_box(&ms),
    ));
    let value = black_box(Value::Null);
    let _ = black_box(w_val(&mut buf, &value));
    let _ = black_box(ext::w_val_ext(&mut buf, &value));
    let sl = black_box(vec![value.clone(), value.clone()]);
    let _ = black_box(w_slice(&mut buf, &sl));
    let _ = black_box(ext::w_slice_ext(&mut buf, &sl));
    let mut mp = Map::new();
    mp.insert("k".to_string(), value);
    let _ = black_box(w_map(&mut buf, black_box(&mp)));
    let _ = black_box(ext2::keep_val_fn(
        &Value::Null,
        &mut serde_json::Serializer::new(&mut buf),
    ));
    black_box((&v2, &v3, &buf));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn value_serialize_via_keep_val_fn_and_ext() {
        let v = json!({
            "neg": i64::MIN,
            "pos": u64::MAX,
            "flt": 3.25,
            "txt": "hello\\world",
            "arr": [true, false, null]
        });
        let mut a = Vec::new();
        let mut b = Vec::new();
        ext::w_val_ext(&mut a, &v).unwrap();
        ext2::keep_val_fn(&v, &mut serde_json::Serializer::new(&mut b)).unwrap();
        assert_eq!(a, b);
        let parsed: Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(parsed, v);
    }

    #[test]
    fn pretty_u64_and_string_collections() {
        let mut buf = Vec::new();
        w_u64_pretty(
            &mut buf,
            &[9],
            &VecDeque::from([10]),
            &BTreeSet::from([11]),
            &BTreeMap::from([("k".to_string(), 12)]),
        )
        .unwrap();
        assert!(std::str::from_utf8(&buf).unwrap().contains("\"k\": 12"));
        buf.clear();
        w_strs(
            &mut buf,
            &["a".to_string()],
            &VecDeque::from(["b".to_string()]),
            &BTreeSet::from(["c".to_string()]),
            &BTreeMap::from([("d".to_string(), "e".to_string())]),
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(&buf).unwrap(),
            "[\"a\"][\"b\"][\"c\"]{\"d\":\"e\"}"
        );
    }
}
