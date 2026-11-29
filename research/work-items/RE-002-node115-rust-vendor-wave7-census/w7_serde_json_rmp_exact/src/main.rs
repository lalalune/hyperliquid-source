use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hint::black_box;
use std::io::Cursor;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ex_ser_de<T>(val: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    if let Ok(jv) = serde_json::to_vec(val) {
        let _ = black_box(serde_json::from_slice::<T>(&jv));
        let _ = black_box(serde_json::from_reader::<_, T>(Cursor::new(&jv)));
        let mut de = serde_json::Deserializer::from_slice(&jv);
        let _ = black_box(serde_path_to_error::deserialize::<_, T>(&mut de));
    }
    if let Ok(js) = serde_json::to_string(val) {
        let _ = black_box(serde_json::from_str::<T>(&js));
    }
    if let Ok(jp) = serde_json::to_string_pretty(val) {
        let _ = black_box(jp);
    }
    let mut w = Vec::new();
    let _ = serde_json::to_writer(&mut w, val);
    let _ = serde_json::to_writer_pretty(&mut w, val);
    if let Ok(v) = serde_json::to_value(val) {
        let _ = black_box(serde_json::from_value::<T>(v));
    }
    if let Ok(mv) = rmp_serde::to_vec(val) {
        let _ = black_box(rmp_serde::from_slice::<T>(&mv));
        let _ = black_box(rmp_serde::from_read::<_, T>(Cursor::new(&mv)));
    }
    if let Ok(mn) = rmp_serde::to_vec_named(val) {
        let _ = black_box(rmp_serde::from_slice::<T>(&mn));
    }
    let mut mw = Vec::new();
    let _ = rmp_serde::encode::write(&mut mw, val);
    let _ = rmp_serde::encode::write_named(&mut mw, val);
    black_box((w, mw));
}

fn main() {
    ex_ser_de(&true);
    ex_ser_de(&42u8);
    ex_ser_de(&42u16);
    ex_ser_de(&42u32);
    ex_ser_de(&42u64);
    ex_ser_de(&-42i64);
    ex_ser_de(&42u128);
    ex_ser_de(&3.14f64);
    ex_ser_de(&String::from("hyperliquid"));
    ex_ser_de(&[7u8; 20]);
    ex_ser_de(&[9u8; 32]);
    ex_ser_de(&vec![1u8, 2, 3, 4]);
    ex_ser_de(&vec![1u32, 2, 3]);
    ex_ser_de(&vec![1u64, 2, 3]);
    ex_ser_de(&vec![String::from("a"), String::from("b")]);
    ex_ser_de(&vec![[1u8; 20], [2u8; 20]]);
    ex_ser_de(&vec![[1u8; 32], [2u8; 32]]);
    ex_ser_de(&Some(String::from("opt")));
    ex_ser_de(&Some(123u64));
    ex_ser_de(&Some(vec![1u8; 8]));
    ex_ser_de(&(1u64, 2u64));
    ex_ser_de(&(String::from("k"), 1u64));
    ex_ser_de(&(1u64, String::from("v")));
    ex_ser_de(&(String::from("a"), String::from("b")));
    ex_ser_de(&([1u8; 20], 1u64));
    ex_ser_de(&(1u64, 2u64, 3u64));

    let jv: serde_json::Value = serde_json::json!({"a": 1, "b": [true, "x", null, 2.5], "c": {"d": -7}});
    ex_ser_de(&jv);
    ex_ser_de(&vec![jv.clone()]);
    if let serde_json::Value::Object(map) = jv.clone() {
        ex_ser_de(&map);
    }
    let rv: Box<serde_json::value::RawValue> = serde_json::value::RawValue::from_string("{\"x\":1}".into()).unwrap();
    ex_ser_de(&rv);
    ex_ser_de(&vec![rv]);

    ex_ser_de(&BTreeMap::from([(String::from("k"), jv.clone())]));
    ex_ser_de(&BTreeMap::from([(String::from("k"), String::from("v"))]));
    ex_ser_de(&BTreeMap::from([(String::from("k"), 1u64)]));
    ex_ser_de(&BTreeMap::from([(1u64, 2u64)]));
    ex_ser_de(&BTreeMap::from([(1u64, String::from("v"))]));
    ex_ser_de(&BTreeMap::from([(1u64, vec![1u8; 4])]));
    ex_ser_de(&BTreeMap::from([([1u8; 20], 1u64)]));
    ex_ser_de(&BTreeSet::from([String::from("a")]));
    ex_ser_de(&BTreeSet::from([1u64, 2]));
    ex_ser_de(&BTreeSet::from([[1u8; 20]]));

    ex_ser_de(&HashMap::from([(String::from("k"), jv.clone())]));
    ex_ser_de(&HashMap::from([(String::from("k"), String::from("v"))]));
    ex_ser_de(&HashMap::from([(String::from("k"), 1u64)]));
    ex_ser_de(&HashMap::from([(1u64, 2u64)]));
    ex_ser_de(&HashSet::from([String::from("a")]));
    ex_ser_de(&HashSet::from([1u64]));

    let mut im1 = indexmap::IndexMap::new();
    im1.insert(String::from("k"), jv.clone());
    ex_ser_de(&im1);
    let mut im2 = indexmap::IndexMap::new();
    im2.insert(String::from("k"), 1u64);
    ex_ser_de(&im2);
    let mut hb1 = hashbrown::HashMap::new();
    hb1.insert(String::from("k"), 1u64);
    ex_ser_de(&hb1);

    ex_ser_de(&VecDeque::from([1u64, 2, 3]));
    ex_ser_de(&VecDeque::from([String::from("a")]));
    ex_ser_de(&bytes::Bytes::from_static(b"hello"));
    let mut sv = smallvec::SmallVec::<[u8; 32]>::new();
    sv.extend_from_slice(b"abc");
    ex_ser_de(&sv);

    let nd = chrono::NaiveDate::from_ymd_opt(2026, 11, 27).unwrap();
    let ndt = nd.and_hms_opt(12, 0, 0).unwrap();
    let dt = chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(ndt, chrono::Utc);
    ex_ser_de(&nd);
    ex_ser_de(&ndt);
    ex_ser_de(&dt);
}
