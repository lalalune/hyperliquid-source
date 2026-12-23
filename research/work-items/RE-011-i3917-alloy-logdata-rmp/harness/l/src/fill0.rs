use alloy_primitives::Address;
use serde::Serialize;
use std::collections::BTreeMap;
#[derive(Serialize)]
pub struct S0_0 { pub f00a: bool, pub f00b: Vec<String>, pub f00c: u64, pub f00d: u32, pub f00e: Option<Address> }
#[derive(Serialize)]
pub struct S0_1 { pub f01a: Option<u64>, pub f01b: i64, pub f01c: u64 }
#[derive(Serialize)]
pub struct S0_2 { pub f02a: String, pub f02b: u64, pub f02c: u32, pub f02d: Vec<String>, pub f02e: Vec<String>, pub f02f: u32, pub f02g: String }
#[derive(Serialize)]
pub struct S0_3 { pub f03a: Option<Address>, pub f03b: Vec<String>, pub f03c: u64 }
#[derive(Serialize)]
pub struct S0_4 { pub f04a: u32, pub f04b: String, pub f04c: Vec<S0_3>, pub f04d: Vec<S0_3>, pub f04e: i64, pub f04f: u64, pub f04g: i64 }
#[derive(Serialize)]
pub struct S0_5 { pub f05a: Vec<String>, pub f05b: u64, pub f05c: String, pub f05d: u64, pub f05e: Option<Address>, pub f05f: bool, pub f05g: Vec<u64> }
#[derive(Serialize)]
pub struct S0_6 { pub f06a: bool, pub f06b: Option<Address>, pub f06c: u32, pub f06d: i64, pub f06e: Vec<u64>, pub f06f: Option<Address> }
#[derive(Serialize)]
pub struct S0_7 { pub f07a: u32, pub f07b: i64, pub f07c: i64, pub f07d: Vec<S0_6> }
#[derive(Serialize)]
pub struct S0_8 { pub f08a: Option<u64>, pub f08b: u32, pub f08c: Option<Address>, pub f08d: u32 }
#[derive(Serialize)]
pub struct S0_9 { pub f09a: u64, pub f09b: i64, pub f09c: String, pub f09d: Address, pub f09e: Vec<S0_8>, pub f09f: Option<Address>, pub f09g: Vec<String> }
#[derive(Serialize)]
pub struct S0_10 { pub f010a: Address, pub f010b: i64, pub f010c: Address, pub f010d: Option<u64>, pub f010e: Vec<u64> }
#[derive(Serialize)]
pub struct S0_11 { pub f011a: bool, pub f011b: String, pub f011c: u32, pub f011d: i64 }
#[derive(Serialize)]
pub struct S0_12 { pub f012a: Option<Address>, pub f012b: Address, pub f012c: Option<u64>, pub f012d: Address, pub f012e: Vec<u64> }
#[derive(Serialize)]
pub struct S0_13 { pub f013a: u32, pub f013b: u32, pub f013c: Option<Address>, pub f013d: Vec<String>, pub f013e: bool, pub f013f: Option<u64>, pub f013g: bool }
#[derive(Serialize)]
pub struct All { pub a0: BTreeMap<String, S0_0>, pub a1: BTreeMap<String, S0_1>, pub a2: BTreeMap<String, S0_2>, pub a3: BTreeMap<String, S0_3>, pub a4: BTreeMap<String, S0_4>, pub a5: BTreeMap<String, S0_5>, pub a6: BTreeMap<String, S0_6>, pub a7: BTreeMap<String, S0_7>, pub a8: BTreeMap<String, S0_8>, pub a9: BTreeMap<String, S0_9>, pub a10: BTreeMap<String, S0_10>, pub a11: BTreeMap<String, S0_11>, pub a12: BTreeMap<String, S0_12>, pub a13: BTreeMap<String, S0_13> }
