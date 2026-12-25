use alloy_primitives::Address;
use serde::Serialize;
use std::collections::BTreeMap;
#[derive(Serialize)]
pub struct S2_0 { pub f20a: u64, pub f20b: Address, pub f20c: Option<Address>, pub f20d: Vec<String>, pub f20e: Vec<String>, pub f20f: Vec<String>, pub f20g: Vec<String> }
#[derive(Serialize)]
pub struct S2_1 { pub f21a: Address, pub f21b: Vec<S2_0>, pub f21c: Vec<String> }
#[derive(Serialize)]
pub struct S2_2 { pub f22a: String, pub f22b: u32, pub f22c: String }
#[derive(Serialize)]
pub struct S2_3 { pub f23a: bool, pub f23b: u32, pub f23c: Option<u64>, pub f23d: i64, pub f23e: u64, pub f23f: u32 }
#[derive(Serialize)]
pub struct S2_4 { pub f24a: i64, pub f24b: bool, pub f24c: Option<Address> }
#[derive(Serialize)]
pub struct S2_5 { pub f25a: Option<u64>, pub f25b: i64, pub f25c: u64 }
#[derive(Serialize)]
pub struct S2_6 { pub f26a: String, pub f26b: i64, pub f26c: Vec<String> }
#[derive(Serialize)]
pub struct S2_7 { pub f27a: Vec<S2_6>, pub f27b: Vec<u64>, pub f27c: Option<u64>, pub f27d: i64 }
#[derive(Serialize)]
pub struct S2_8 { pub f28a: Address, pub f28b: u32, pub f28c: u32, pub f28d: Address, pub f28e: Address }
#[derive(Serialize)]
pub struct S2_9 { pub f29a: Address, pub f29b: Vec<u64>, pub f29c: u32, pub f29d: bool, pub f29e: u32, pub f29f: Option<u64> }
#[derive(Serialize)]
pub struct S2_10 { pub f210a: Address, pub f210b: bool, pub f210c: Option<Address>, pub f210d: u64, pub f210e: String }
#[derive(Serialize)]
pub struct S2_11 { pub f211a: Option<u64>, pub f211b: bool, pub f211c: Option<Address>, pub f211d: u64, pub f211e: Option<Address>, pub f211f: Vec<u64>, pub f211g: Vec<S2_10> }
#[derive(Serialize)]
pub struct S2_12 { pub f212a: Vec<u64>, pub f212b: Option<Address>, pub f212c: Option<u64> }
#[derive(Serialize)]
pub struct S2_13 { pub f213a: Option<u64>, pub f213b: String, pub f213c: Option<Address>, pub f213d: Option<Address> }
#[derive(Serialize)]
pub struct All { pub a0: BTreeMap<String, S2_0>, pub a1: BTreeMap<String, S2_1>, pub a2: BTreeMap<String, S2_2>, pub a3: BTreeMap<String, S2_3>, pub a4: BTreeMap<String, S2_4>, pub a5: BTreeMap<String, S2_5>, pub a6: BTreeMap<String, S2_6>, pub a7: BTreeMap<String, S2_7>, pub a8: BTreeMap<String, S2_8>, pub a9: BTreeMap<String, S2_9>, pub a10: BTreeMap<String, S2_10>, pub a11: BTreeMap<String, S2_11>, pub a12: BTreeMap<String, S2_12>, pub a13: BTreeMap<String, S2_13> }
