#![forbid(unsafe_code)]
#![allow(dead_code)]

use primitive_types::{H160, U256};
use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize)]
struct User(H160);
#[derive(Deserialize)]
struct Wei(u64);
#[derive(Deserialize)]
struct Epoch(u64);
#[derive(Deserialize)]
struct CWithdrawal {
    user: User,
    wei: Wei,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubBuilder {
    b: User,
    s: Epoch,
}
#[derive(Deserialize)]
struct L1ToEvmNativeTokenTransfer {
    wei: U256,
    user: User,
}

#[inline(never)]
pub fn exercise_all(s: &str) {
    let _ = black_box(serde_json::from_str::<Vec<L1ToEvmNativeTokenTransfer>>(s));
    let _ = black_box(serde_json::from_str::<Vec<CWithdrawal>>(s));
    let _ = black_box(serde_json::from_str::<Vec<SubBuilder>>(s));
}
