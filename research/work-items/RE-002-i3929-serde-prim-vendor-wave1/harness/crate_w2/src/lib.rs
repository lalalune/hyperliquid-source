#![forbid(unsafe_code)]
use primitive_types::{H128, H160, H256, H512, U128, U256, U512};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hint::black_box as bb;

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Opq1(pub u64);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Opq2(pub u64, pub u64);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Opq3(pub u64, pub u64, pub u64);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Opq4(pub [u64; 4]);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Opq6(pub [u64; 6]);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Opq8(pub [u64; 8]);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DropS1(pub String);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DropS2(pub String, pub u64);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DropS3(pub String, pub u64, pub u64);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DropS4(pub String, pub String);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DropV1(pub Vec<u8>);
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DropV2(pub Vec<u64>, pub u64);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum UntaggedMega {
    V0(bool),
    V1(u8),
    V2(u16),
    V3(u32),
    V4(u64),
    V5(u128),
    V6(i64),
    V7(f64),
    V8(String),
    V9(H160),
    V10(H256),
    V11(U256),
    V12(U128),
    V13(U512),
    V14(H512),
    V15(H128),
    V16(Option<H160>),
    V17(Option<H256>),
    V18(Option<U256>),
    V19(Option<u64>),
    V20(Option<String>),
    V21(Vec<u8>),
    V22(Vec<u64>),
    V23(Vec<String>),
    V24(Vec<H160>),
    V25(Vec<H256>),
    V26(Vec<U256>),
    V27((H160, u64)),
    V28((H160, U256)),
    V29((String, u64)),
    V30((u64, u64)),
    V31((u64, u64, u64)),
    V32(BTreeMap<String, u64>),
    V33(BTreeMap<H160, u64>),
    V34(BTreeMap<H160, U256>),
    V35(BTreeMap<u64, u64>),
    V36(HashMap<String, String>),
    V37(HashMap<H160, u64>),
    V38(BTreeSet<H160>),
    V39(BTreeSet<String>),
    V40(HashSet<H160>),
    V41(VecDeque<u64>),
    V42(VecDeque<H160>),
    V43(Opq1),
    V44(Opq2),
    V45(Opq3),
    V46(Opq4),
    V47(Opq6),
    V48(Opq8),
    V49(DropS1),
    V50(DropS2),
    V51(DropS3),
    V52(DropS4),
    V53(DropV1),
    V54(DropV2),
    V55(Vec<Opq2>),
    V56(Vec<Opq4>),
    V57(Vec<DropS2>),
    V58(Option<Opq2>),
    V59(Option<Opq4>),
    V60(Option<DropS2>),
    V61([u8; 20]),
    V62([u8; 32]),
    V63(serde_json::Value),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum IntTaggedMega {
    A { a: H160, b: H256, c: U256, d: Option<H160>, e: Vec<H160> },
    B { a: u64, b: String, c: bool, d: Option<u64>, e: Option<String>, f: Vec<u64>, g: Vec<String> },
    C { m1: BTreeMap<String, u64>, m2: BTreeMap<H160, U256>, m3: HashMap<String, String>, s1: BTreeSet<H160> },
    D { x1: Opq1, x2: Opq2, x3: Opq3, x4: Opq4, x6: Opq6, x8: Opq8, d1: DropS1, d2: DropS2, d3: DropS3, d4: DropS4 },
    E { p1: (H160, u64), p2: (H160, U256), p3: (String, u64), p4: (u64, u64), p5: (u64, u64, u64) },
    F { v1: Vec<Opq2>, v2: Vec<Opq4>, v3: Vec<DropS2>, v4: Vec<(H160, U256)>, v5: Vec<(String, u64)> },
    G { h128: H128, h512: H512, u128: U128, u512: U512, b20: [u8; 20], b32: [u8; 32] },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum AdjTaggedMega {
    H160(H160),
    H256(H256),
    U256(U256),
    OptH160(Option<H160>),
    OptU256(Option<U256>),
    OptStr(Option<String>),
    OptU64(Option<u64>),
    VecH160(Vec<H160>),
    VecH256(Vec<H256>),
    VecU256(Vec<U256>),
    VecU64(Vec<u64>),
    VecStr(Vec<String>),
    VecOpq2(Vec<Opq2>),
    VecOpq4(Vec<Opq4>),
    VecDropS2(Vec<DropS2>),
    MapSU(BTreeMap<String, u64>),
    MapHU(BTreeMap<H160, U256>),
    MapHH(HashMap<H160, H256>),
    PairHU(H160, U256),
    PairSU(String, u64),
    Triple(u64, u64, u64),
    Opq2(Opq2),
    Opq4(Opq4),
    DropS2(DropS2),
    DropS4(DropS4),
    Raw(Box<serde_json::value::RawValue>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlatOuter {
    pub id: u64,
    #[serde(flatten)]
    pub inner: IntTaggedMega,
}

#[inline(never)]
pub fn exercise_codec<T: Serialize + for<'de> Deserialize<'de>>(js: &str, mp: &[u8]) -> usize {
    let mut acc = 0usize;
    if let Ok(v) = serde_json::from_str::<T>(js) {
        acc += serde_json::to_string(&v).map(|s| s.len()).unwrap_or(0);
        acc += serde_json::to_string_pretty(&v).map(|s| s.len()).unwrap_or(0);
        acc += serde_json::to_vec(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec_named(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(v) = serde_json::from_slice::<T>(mp) {
        acc += rmp_serde::to_vec(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(v) = serde_json::from_reader::<_, T>(std::io::Cursor::new(mp)) {
        acc += serde_json::to_vec(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(v) = rmp_serde::from_slice::<T>(mp) {
        acc += serde_json::to_string(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec_named(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(v) = rmp_serde::from_read::<_, T>(std::io::Cursor::new(mp)) {
        acc += rmp_serde::to_vec(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(js) {
        if let Ok(v) = serde_json::from_value::<T>(val) {
            acc += serde_json::to_value(&v).is_ok() as usize;
        }
    }
    acc
}

pub fn run_all(js: &str, mp: &[u8]) -> usize {
    let mut acc = 0usize;
    acc += exercise_codec::<UntaggedMega>(js, mp);
    acc += exercise_codec::<IntTaggedMega>(js, mp);
    acc += exercise_codec::<AdjTaggedMega>(js, mp);
    acc += exercise_codec::<FlatOuter>(js, mp);
    // Direct collection / primitive codecs
    acc += exercise_codec::<Vec<H160>>(js, mp);
    acc += exercise_codec::<Vec<H256>>(js, mp);
    acc += exercise_codec::<Vec<U256>>(js, mp);
    acc += exercise_codec::<Vec<(H160, U256)>>(js, mp);
    acc += exercise_codec::<Vec<(H160, u64)>>(js, mp);
    acc += exercise_codec::<Vec<(String, u64)>>(js, mp);
    acc += exercise_codec::<Vec<(u64, u64)>>(js, mp);
    acc += exercise_codec::<Vec<Opq1>>(js, mp);
    acc += exercise_codec::<Vec<Opq2>>(js, mp);
    acc += exercise_codec::<Vec<Opq3>>(js, mp);
    acc += exercise_codec::<Vec<Opq4>>(js, mp);
    acc += exercise_codec::<Vec<Opq6>>(js, mp);
    acc += exercise_codec::<Vec<Opq8>>(js, mp);
    acc += exercise_codec::<Vec<DropS1>>(js, mp);
    acc += exercise_codec::<Vec<DropS2>>(js, mp);
    acc += exercise_codec::<Vec<DropS3>>(js, mp);
    acc += exercise_codec::<Vec<DropS4>>(js, mp);
    acc += exercise_codec::<BTreeMap<H160, U256>>(js, mp);
    acc += exercise_codec::<BTreeMap<H160, u64>>(js, mp);
    acc += exercise_codec::<BTreeMap<H160, Opq2>>(js, mp);
    acc += exercise_codec::<BTreeMap<H160, DropS2>>(js, mp);
    acc += exercise_codec::<BTreeMap<String, u64>>(js, mp);
    acc += exercise_codec::<BTreeMap<String, String>>(js, mp);
    acc += exercise_codec::<BTreeMap<String, Opq2>>(js, mp);
    acc += exercise_codec::<BTreeMap<String, DropS2>>(js, mp);
    acc += exercise_codec::<BTreeMap<u64, Opq2>>(js, mp);
    acc += exercise_codec::<BTreeMap<u64, DropS2>>(js, mp);
    acc += exercise_codec::<HashMap<H160, U256>>(js, mp);
    acc += exercise_codec::<HashMap<H160, u64>>(js, mp);
    acc += exercise_codec::<HashMap<String, u64>>(js, mp);
    acc += exercise_codec::<HashMap<String, String>>(js, mp);
    acc += exercise_codec::<BTreeSet<H160>>(js, mp);
    acc += exercise_codec::<BTreeSet<H256>>(js, mp);
    acc += exercise_codec::<BTreeSet<u64>>(js, mp);
    acc += exercise_codec::<BTreeSet<String>>(js, mp);
    acc += exercise_codec::<VecDeque<H160>>(js, mp);
    acc += exercise_codec::<VecDeque<Opq2>>(js, mp);
    acc += exercise_codec::<VecDeque<DropS2>>(js, mp);
    bb(acc)
}
