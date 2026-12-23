use alloy_primitives::Address;
use serde::Serialize;
use std::collections::BTreeMap;
#[derive(Serialize)]
pub struct S1_0 { pub f10a: Vec<String>, pub f10b: u64, pub f10c: u32, pub f10d: Option<Address>, pub f10e: i64, pub f10f: Option<u64> }
#[derive(Serialize)]
pub struct S1_1 { pub f11a: Option<u64>, pub f11b: i64, pub f11c: Address, pub f11d: i64, pub f11e: Address }
#[derive(Serialize)]
pub struct S1_2 { pub f12a: u32, pub f12b: Vec<u64>, pub f12c: Address }
#[derive(Serialize)]
pub struct S1_3 { pub f13a: u64, pub f13b: Vec<u64>, pub f13c: Vec<S1_2> }
#[derive(Serialize)]
pub struct S1_4 { pub f14a: Vec<S1_3>, pub f14b: Address, pub f14c: Vec<u64>, pub f14d: Vec<String>, pub f14e: Vec<S1_3>, pub f14f: Option<u64>, pub f14g: u64 }
#[derive(Serialize)]
pub struct S1_5 { pub f15a: Option<u64>, pub f15b: bool, pub f15c: i64, pub f15d: u32, pub f15e: Address, pub f15f: u64 }
#[derive(Serialize)]
pub struct S1_6 { pub f16a: Vec<u64>, pub f16b: bool, pub f16c: String, pub f16d: Vec<String> }
#[derive(Serialize)]
pub struct S1_7 { pub f17a: Address, pub f17b: u32, pub f17c: bool, pub f17d: Address, pub f17e: Vec<String>, pub f17f: Option<Address> }
#[derive(Serialize)]
pub struct S1_8 { pub f18a: bool, pub f18b: Vec<String>, pub f18c: Option<Address>, pub f18d: Vec<u64>, pub f18e: Vec<String> }
#[derive(Serialize)]
pub struct S1_9 { pub f19a: Vec<S1_8>, pub f19b: Vec<String>, pub f19c: String, pub f19d: bool, pub f19e: u32 }
#[derive(Serialize)]
pub struct S1_10 { pub f110a: bool, pub f110b: String, pub f110c: Vec<S1_9>, pub f110d: String }
#[derive(Serialize)]
pub struct S1_11 { pub f111a: Address, pub f111b: i64, pub f111c: bool }
#[derive(Serialize)]
pub struct S1_12 { pub f112a: Vec<u64>, pub f112b: u64, pub f112c: bool, pub f112d: Vec<String>, pub f112e: Option<Address> }
#[derive(Serialize)]
pub struct S1_13 { pub f113a: i64, pub f113b: i64, pub f113c: Option<u64>, pub f113d: bool, pub f113e: Option<Address> }
#[derive(Serialize)]
pub struct All { pub a0: BTreeMap<String, S1_0>, pub a1: BTreeMap<String, S1_1>, pub a2: BTreeMap<String, S1_2>, pub a3: BTreeMap<String, S1_3>, pub a4: BTreeMap<String, S1_4>, pub a5: BTreeMap<String, S1_5>, pub a6: BTreeMap<String, S1_6>, pub a7: BTreeMap<String, S1_7>, pub a8: BTreeMap<String, S1_8>, pub a9: BTreeMap<String, S1_9>, pub a10: BTreeMap<String, S1_10>, pub a11: BTreeMap<String, S1_11>, pub a12: BTreeMap<String, S1_12>, pub a13: BTreeMap<String, S1_13> }
