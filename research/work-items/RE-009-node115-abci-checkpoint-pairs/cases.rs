use super::*;
use rmp_serde::{config::BytesMode, from_slice, to_vec, to_vec_named};
use serde::ser::SerializeSeq;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};

// Explicitly request the unknown-length path without allocating 2^32 entries.
struct Buffered<'a, K, V>(&'a SeqMap<K, V>);
impl<K: Serialize, V: Serialize> Serialize for Buffered<'_, K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(None)?;
        for row in &self.0 .0 {
            seq.serialize_element(&row)?;
        }
        seq.end()
    }
}

fn check_buffers<K: Serialize, V: Serialize>(rows: &SeqMap<K, V>) {
    let expected = to_vec_named(rows).unwrap();
    assert_eq!(to_vec_named(&Buffered(rows)).unwrap(), expected);
    assert_eq!(to_vec(&Buffered(rows)).unwrap(), to_vec(rows).unwrap());
    let mut forced = rmp_serde::Serializer::new(Vec::new())
        .with_struct_map()
        .with_bytes(BytesMode::ForceAll);
    Buffered(rows).serialize(&mut forced).unwrap();
    assert_eq!(forced.into_inner(), expected);
    for n in 0..expected.len() {
        let mut buf = vec![0; n];
        assert!(rmp_serde::encode::write_named(&mut buf.as_mut_slice(), rows).is_err());
    }
}

fn payment(mask: u8) -> PriorityGasPaid {
    PriorityGasPaid {
        w: if mask & 1 == 0 { 0 } else { u64::MAX },
        u: if mask & 2 == 0 { 0 } else { 128 },
        c: if mask & 4 == 0 { 0 } else { -33 },
        p: if mask & 8 == 0 { 0 } else { i64::MIN },
    }
}

fn limits(mask: u8) -> BackstopLiquidatorTokenParams {
    BackstopLiquidatorTokenParams {
        p: (mask & 1 != 0).then_some(NonZeroU64::MIN),
        upper: (mask & 2 != 0).then_some(NonZeroU64::MAX),
        c: (mask & 4 != 0).then_some(0),
    }
}

#[test]
fn sparse_values_and_absent_vs_zero() {
    for mask in 0_u8..16 {
        let named = to_vec_named(&payment(mask)).unwrap();
        let compact = to_vec(&payment(mask)).unwrap();
        assert_eq!(named[0], 0x80 + mask.count_ones() as u8);
        assert_eq!(compact[0], 0x90 + mask.count_ones() as u8);
        let v: Value = from_slice(&named).unwrap();
        let c: Value = from_slice(&compact).unwrap();
        let fields = [
            ("w", json!(u64::MAX)),
            ("u", json!(128)),
            ("C", json!(-33)),
            ("P", json!(i64::MIN)),
        ];
        let mut expected = Vec::new();
        for (i, (key, value)) in fields.into_iter().enumerate() {
            if mask & (1 << i) != 0 {
                assert_eq!(v[key], value);
                expected.push(value);
            } else {
                assert!(v.get(key).is_none());
            }
        }
        assert_eq!(c, Value::Array(expected));
    }
    for mask in 0_u8..8 {
        let named = to_vec_named(&limits(mask)).unwrap();
        let compact = to_vec(&limits(mask)).unwrap();
        let v: Value = from_slice(&named).unwrap();
        let c: Value = from_slice(&compact).unwrap();
        let mut expected = Vec::new();
        for (i, (key, value)) in [("p", json!(1)), ("P", json!(u64::MAX)), ("c", json!(0))]
            .into_iter()
            .enumerate()
        {
            if mask & (1 << i) != 0 {
                assert_eq!(v[key], value);
                expected.push(value);
            } else {
                assert!(v.get(key).is_none());
            }
        }
        assert_eq!(c, Value::Array(expected));
    }
    assert_eq!(to_vec_named(&limits(4)).unwrap(), [0x81, 0xa1, b'c', 0]);
}

#[test]
fn insertion_order_replacement_and_layout() {
    let mut paid: Paid = SeqMap(IndexMap::new());
    let mut er = SeqMap(IndexMap::new());
    check_buffers(&paid);
    check_buffers(&er);
    for n in [9_u8, 1, 6] {
        paid.0.insert(User(Address([n; 20])), payment(n));
        er.0.insert(BoleToken(n as usize), limits(n));
    }
    paid.0.insert(User(Address([9; 20])), payment(4));
    er.0.insert(BoleToken(9), limits(4));
    check_buffers(&paid);
    check_buffers(&er);
    let a: Value = from_slice(&to_vec_named(&paid).unwrap()).unwrap();
    let b: Value = from_slice(&to_vec_named(&er).unwrap()).unwrap();
    assert_eq!(a[0], json!([format!("0x{}", "09".repeat(20)), {"C":-33}]));
    assert_eq!(b[0], json!([9, {"c":0}]));
    assert_eq!(b[1][0], 1);
    assert_eq!(b[2][0], 6);
    assert_eq!(a.as_array().unwrap().len(), 3);
    assert_eq!(b.as_array().unwrap().len(), 3);
    fn stride<K, V>(rows: &IndexMap<K, V>) -> (usize, usize) {
        let (k, v) = rows.get_index(0).unwrap();
        let (_, next) = rows.get_index(1).unwrap();
        let start = v as *const V as usize;
        (
            next as *const V as usize - start,
            k as *const K as usize - start,
        )
    }
    assert_eq!(stride(&paid.0), (64, 40));
    assert_eq!(stride(&er.0), (48, 40));
    assert_eq!(size_of::<Paid>(), 72);
    assert_eq!(offset_of!(PriorityTracker, pgp), 64);
    assert_eq!(offset_of!(PriorityTracker, gpa), 136);
    assert_eq!(offset_of!(BackstopLiquidator, er), 16);
    assert_eq!(offset_of!(BackstopLiquidatorTokenParams, c), 0);
    assert_eq!(offset_of!(BackstopLiquidatorTokenParams, p), 16);
    assert_eq!(offset_of!(BackstopLiquidatorTokenParams, upper), 24);
    assert_eq!(size_of::<BolePool>(), 336);
}

#[test]
fn optional_map_and_duration() {
    let mut b = BackstopLiquidator {
        e: None,
        er: SeqMap(IndexMap::new()),
    };
    assert_eq!(to_vec_named(&b).unwrap(), [0x80]);
    assert_eq!(to_vec(&b).unwrap(), [0x90]);
    b.er.0.insert(BoleToken(5), limits(4));
    assert_eq!(
        from_slice::<Value>(&to_vec_named(&b).unwrap()).unwrap(),
        json!({"er":[[5,{"c":0}]]})
    );
    b.e = Some(Duration(0.0));
    assert_eq!(
        from_slice::<Value>(&to_vec(&b).unwrap()).unwrap(),
        json!([0.0, [[5, [0]]]])
    );
    b.er.0.clear();
    assert_eq!(
        from_slice::<Value>(&to_vec_named(&b).unwrap()).unwrap(),
        json!({"e":0.0})
    );
}

#[test]
fn default_counters_and_nonempty_limits() {
    let mut b = BoleUserState {
        o: UserCounter::default(),
        t: L1Map::Small(VecDeque::new()),
    };
    assert_eq!(to_vec_named(&b).unwrap(), [0x81, 0xa1, b't', 0x90]);
    b.o.0.n = 2;
    assert_eq!(
        to_vec_named(&b).unwrap(),
        [0x82, 0xa1, b'o', 0x81, 0xa1, b'n', 2, 0xa1, b't', 0x90]
    );
    assert_eq!(to_vec_named(&BucketCounter::default()).unwrap(), [0x80]);
    assert_eq!(
        to_vec_named(&BucketLimits {
            n: 0,
            m: NonZeroU64::MIN
        })
        .unwrap(),
        [0x81, 0xa1, b'm', 1]
    );
    let mut r = Reserves {
        u: false,
        p: FpDecimal(13),
        t: L1Map::Large(BTreeMap::new()),
    };
    assert_eq!(
        to_vec_named(&r).unwrap(),
        [0x82, 0xa1, b'p', 13, 0xa1, b't', 0x90]
    );
    r.u = true;
    assert_eq!(
        to_vec_named(&r).unwrap(),
        [0x83, 0xa1, b'u', 0xc3, 0xa1, b'p', 13, 0xa1, b't', 0x90]
    );
}
