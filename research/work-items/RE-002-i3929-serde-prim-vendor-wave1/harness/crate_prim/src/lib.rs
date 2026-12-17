#![forbid(unsafe_code)]
use primitive_types::{H128, H160, H256, H512, U128, U256, U512};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::hint::black_box as bb;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum UntaggedPrim {
    A { addr: H160, hash: H256, val: U256 },
    B { h128: H128, h512: H512, u128: U128, u512: U512 },
    C(H160, H256, U256),
    D(Option<H160>, Vec<H160>, Vec<H256>, Vec<U256>),
    E(BTreeMap<H160, U256>),
    F(HashMap<H160, H256>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum TaggedPrim {
    One { user: H160, amount: U256, tx: H256, extra: Option<H160> },
    Two { users: Vec<H160>, hashes: Vec<H256>, amounts: Vec<U256>, big: U512, small: U128 },
    Three { map: BTreeMap<H160, U256>, opt_h: Option<H256>, opt_u: Option<U256> },
    Four { h512: H512, h128: H128, pairs: Vec<(H160, U256)> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum AdjTaggedPrim {
    User(H160),
    Hash(H256),
    Amount(U256),
    Pair(H160, U256),
    VecAddr(Vec<H160>),
    OptAddr(Option<H160>),
    Struct { a: H160, b: H256, c: U256, d: U128, e: U512, f: H512, g: H128 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlainStruct {
    pub a: H160,
    pub b: H256,
    pub c: U256,
    pub d: U128,
    pub e: U512,
    pub f: H512,
    pub g: H128,
    pub oa: Option<H160>,
    pub ob: Option<H256>,
    pub oc: Option<U256>,
    pub va: Vec<H160>,
    pub vb: Vec<H256>,
    pub vc: Vec<U256>,
}

#[inline(never)]
pub fn exercise_all(js: &str, mp: &[u8]) -> usize {
    let mut acc = 0usize;
    if let Ok(v) = serde_json::from_str::<UntaggedPrim>(js) {
        acc += serde_json::to_string(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec_named(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(v) = serde_json::from_str::<TaggedPrim>(js) {
        acc += serde_json::to_string(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec_named(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(v) = serde_json::from_str::<AdjTaggedPrim>(js) {
        acc += serde_json::to_string(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec_named(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(v) = serde_json::from_str::<PlainStruct>(js) {
        acc += serde_json::to_string(&v).map(|s| s.len()).unwrap_or(0);
        acc += rmp_serde::to_vec(&v).map(|s| s.len()).unwrap_or(0);
    }
    if let Ok(v) = serde_json::from_slice::<UntaggedPrim>(mp) { acc += bb(format!("{:?}", v).len()); }
    if let Ok(v) = serde_json::from_slice::<TaggedPrim>(mp) { acc += bb(format!("{:?}", v).len()); }
    if let Ok(v) = serde_json::from_slice::<AdjTaggedPrim>(mp) { acc += bb(format!("{:?}", v).len()); }
    if let Ok(v) = rmp_serde::from_slice::<UntaggedPrim>(mp) { acc += bb(format!("{:?}", v).len()); }
    if let Ok(v) = rmp_serde::from_slice::<TaggedPrim>(mp) { acc += bb(format!("{:?}", v).len()); }
    if let Ok(v) = rmp_serde::from_slice::<AdjTaggedPrim>(mp) { acc += bb(format!("{:?}", v).len()); }
    if let Ok(v) = rmp_serde::from_slice::<PlainStruct>(mp) { acc += bb(format!("{:?}", v).len()); }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(js) {
        let _ = serde_json::from_value::<UntaggedPrim>(val.clone());
        let _ = serde_json::from_value::<TaggedPrim>(val.clone());
        let _ = serde_json::from_value::<AdjTaggedPrim>(val.clone());
        let _ = serde_json::from_value::<PlainStruct>(val);
        acc += 1;
    }
    // Also exercise direct H160/H256/U256/U128/U512/H512/H128 from_str, Display, LowerHex, div_mod
    let u = U256::from_dec_str(js).unwrap_or(U256::from(123456789u64));
    let u2 = U256::from_str_radix(js, 16).unwrap_or(U256::from(7u64));
    let (q, r) = u.div_mod(u2.max(U256::one()));
    acc += format!("{:?} {} {:x} {:x}", q, r, H160::from_low_u64_be(bb(1)), H256::from_low_u64_be(bb(2))).len();
    acc
}
